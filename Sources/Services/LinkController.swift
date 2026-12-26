import Foundation
import CoreWLAN
import SystemConfiguration

/// 网络链路的读写操作。抽成协议是为了能用假实现验证断网/恢复流程，而不真的切断网络。
protocol LinkControlling: Sendable {
    func poweredWiFiInterfaces() async -> [String]
    /// 接口存在且电源关闭。接口已拔出时返回 false，否则恢复流程会永远等待一个不存在的设备。
    func isWiFiOff(_ interface: String) async -> Bool
    /// 返回前会等待实际电源状态变化或超时，结果由调用方用 `isWiFiOff` 核实。
    func setWiFi(_ interface: String, on: Bool) async
    /// 当前活跃的非 Wi-Fi 物理网络服务名称。
    func activeWiredServices() async -> [String]
    /// 服务存在且被停用；已改名或删除的服务返回 false。
    func isServiceOff(_ service: String) async -> Bool
    /// 一次性处理全部服务（只弹一次授权）；失败时返回原因。
    func setServices(_ services: [String], enabled: Bool) async -> String?
    func routablePhysicalInterfaces() -> [String]
}

struct SystemLinkController: LinkControlling {
    /// CoreWLAN 与 SCPreferences 都是同步 XPC 调用，统一放到专用队列，避免阻塞主线程或协作线程池。
    private static let queue = DispatchQueue(label: "app.netguard.link")

    private func onQueue<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            Self.queue.async { continuation.resume(returning: body()) }
        }
    }

    // MARK: - Wi-Fi

    func poweredWiFiInterfaces() async -> [String] {
        await onQueue {
            (CWWiFiClient.shared().interfaces() ?? []).filter { $0.powerOn() }.compactMap(\.interfaceName)
        }
    }

    func isWiFiOff(_ interface: String) async -> Bool {
        await onQueue {
            // interface(withName:) 对不存在的名称也可能返回对象，因此先确认接口确实在列表中。
            let client = CWWiFiClient.shared()
            guard client.interfaceNames()?.contains(interface) == true,
                  let device = client.interface(withName: interface) else { return false }
            return !device.powerOn()
        }
    }

    func setWiFi(_ interface: String, on: Bool) async {
        await onQueue { try? CWWiFiClient.shared().interface(withName: interface)?.setPower(on) }
        if await waitForPower(interface, on: on) { return }
        _ = await ShellRunner.run(
            "/usr/sbin/networksetup", ["-setairportpower", interface, on ? "on" : "off"], timeout: 5
        )
        _ = await waitForPower(interface, on: on)
    }

    private func waitForPower(_ interface: String, on: Bool) async -> Bool {
        for attempt in 0..<8 {
            if attempt > 0 { try? await Task.sleep(nanoseconds: 200_000_000) }
            if await isWiFiOff(interface) == !on { return true }
        }
        return false
    }

    // MARK: - 有线

    func activeWiredServices() async -> [String] {
        await onQueue {
            let active = Set(LocalDiagnosticsService.routablePhysicalInterfaces())
            return Self.services().filter { service in
                guard let interface = SCNetworkServiceGetInterface(service),
                      let bsd = SCNetworkInterfaceGetBSDName(interface) as String?, active.contains(bsd),
                      let type = SCNetworkInterfaceGetInterfaceType(interface) else { return false }
                return SCNetworkServiceGetEnabled(service) && !CFEqual(type, kSCNetworkInterfaceTypeIEEE80211)
            }
            .compactMap { SCNetworkServiceGetName($0) as String? }
        }
    }

    func isServiceOff(_ service: String) async -> Bool {
        await onQueue {
            Self.services().contains { SCNetworkServiceGetName($0) as String? == service && !SCNetworkServiceGetEnabled($0) }
        }
    }

    private static func services() -> [SCNetworkService] {
        guard let preferences = SCPreferencesCreate(nil, "NetGuard" as CFString, nil),
              let current = SCNetworkSetCopyCurrent(preferences),
              let list = SCNetworkSetCopyServices(current) else { return [] }
        return (list as NSArray).map { $0 as! SCNetworkService }
    }

    /// 服务名只通过 argv 传入，并由 AppleScript 的 `quoted form of` 转义；开关参数由脚本内的字面量决定，不拼接外部输入。
    static let serviceScript = """
    on run argv
        if item 1 of argv is "on" then
            set targetState to "on"
        else
            set targetState to "off"
        end if
        set commandText to "failed=0; "
        repeat with position from 2 to count of argv
            set commandText to commandText & "/usr/sbin/networksetup -setnetworkserviceenabled " & quoted form of (item position of argv) & " " & targetState & " || failed=1; "
        end repeat
        do shell script commandText & "exit $failed" with administrator privileges
    end run
    """

    func setServices(_ services: [String], enabled: Bool) async -> String? {
        guard !services.isEmpty else { return nil }
        // 等待用户输入管理员密码，因此给足时间。
        let result = await ShellRunner.run(
            "/usr/bin/osascript", ["-e", Self.serviceScript, enabled ? "on" : "off"] + services, timeout: 90
        )
        switch result.outcome {
        case .timedOut: return "等待管理员授权超时"
        case .cancelled: return "操作被取消"
        case .launchFailed: return "无法启动 osascript"
        case .exited: break
        }
        if result.exitCode == 0 { return nil }
        return result.stderr.contains("-128") ? "未获得管理员授权" : "networksetup 执行失败"
    }

    // MARK: - 链路核实

    func routablePhysicalInterfaces() -> [String] { LocalDiagnosticsService.routablePhysicalInterfaces() }
}
