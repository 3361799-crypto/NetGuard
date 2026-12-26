import Foundation

/// 断网前写入的恢复日志，记录需要恢复的内容。应用崩溃或重启后据此重新显示恢复横幅。
struct RecoveryJournal: Codable, Equatable, Sendable {
    let createdAt: Date
    let reason: String
    var wifiInterfaces: [String]
    var wiredServices: [String]

    var isEmpty: Bool { wifiInterfaces.isEmpty && wiredServices.isEmpty }
}

struct DisconnectOutcome: Equatable, Sendable {
    /// 断网后仍持有可路由地址的物理网卡；非空即"断网不完整"。
    let residualInterfaces: [String]
    let notes: [String]
}

struct RestoreOutcome: Equatable, Sendable {
    let remaining: [String]
    let notes: [String]
    var isComplete: Bool { remaining.isEmpty }
}

actor KillSwitchService {
    private static let journalKey = "killSwitch.recoveryJournal"

    private let link: LinkControlling
    private let defaults: UserDefaults
    private let settleAttempts: Int

    init(link: LinkControlling = SystemLinkController(), defaults: UserDefaults = .standard, settleAttempts: Int = 12) {
        self.link = link
        self.defaults = defaults
        self.settleAttempts = settleAttempts
    }

    var journal: RecoveryJournal? {
        defaults.data(forKey: Self.journalKey).flatMap { try? JSONDecoder().decode(RecoveryJournal.self, from: $0) }
    }

    private func write(_ journal: RecoveryJournal?) {
        if let journal, !journal.isEmpty, let data = try? JSONEncoder().encode(journal) {
            defaults.set(data, forKey: Self.journalKey)
        } else {
            defaults.removeObject(forKey: Self.journalKey)
        }
        // 预写日志必须先落盘，才能开始断网。
        defaults.synchronize()
    }

    // MARK: - 断网

    func disconnect(reason: String, includeWired: Bool) async -> DisconnectOutcome {
        let wifi = await link.poweredWiFiInterfaces()
        let wired = includeWired ? await link.activeWiredServices() : []

        // 上次断网尚未完全恢复时合并，避免丢失待恢复项。
        let previous = journal
        write(RecoveryJournal(
            createdAt: previous?.createdAt ?? Date(),
            reason: reason,
            wifiInterfaces: Self.union(previous?.wifiInterfaces, wifi),
            wiredServices: Self.union(previous?.wiredServices, wired)
        ))

        var notes: [String] = []
        // 先切 Wi-Fi：无需授权、立即生效；有线可能要等待管理员密码。
        for interface in wifi {
            await link.setWiFi(interface, on: false)
            if await !link.isWiFiOff(interface) { notes.append("无法关闭 Wi-Fi（\(interface)）") }
        }
        if let failure = await link.setServices(wired, enabled: false) {
            notes.append("有线网络未断开：\(failure)")
        }
        return DisconnectOutcome(residualInterfaces: await settledResiduals(), notes: notes)
    }

    /// 关闭网卡后内核地址不会立刻消失，短暂轮询后再下结论。
    private func settledResiduals() async -> [String] {
        for _ in 0..<settleAttempts {
            if link.routablePhysicalInterfaces().isEmpty { return [] }
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
        return link.routablePhysicalInterfaces()
    }

    nonisolated func residualInterfaces() -> [String] { link.routablePhysicalInterfaces() }

    // MARK: - 恢复

    func restore() async -> RestoreOutcome {
        // 先剔除用户已自行恢复的部分，避免无谓的管理员授权弹窗。
        guard let pending = await reconcile() else { return RestoreOutcome(remaining: [], notes: []) }
        var notes: [String] = []
        for interface in pending.wifiInterfaces {
            await link.setWiFi(interface, on: true)
            if await link.isWiFiOff(interface) { notes.append("无法打开 Wi-Fi（\(interface)）") }
        }
        if let failure = await link.setServices(pending.wiredServices, enabled: true) {
            notes.append("有线网络未恢复：\(failure)")
        }
        let left = await reconcile()
        return RestoreOutcome(remaining: (left?.wifiInterfaces ?? []) + (left?.wiredServices ?? []), notes: notes)
    }

    /// 核对日志与系统实际状态，剔除用户已自行恢复的部分；全部恢复时清除日志并返回 nil。
    func reconcile() async -> RecoveryJournal? {
        guard var pending = journal else { return nil }
        var wifiLeft: [String] = []
        for interface in pending.wifiInterfaces where await link.isWiFiOff(interface) { wifiLeft.append(interface) }
        var wiredLeft: [String] = []
        for service in pending.wiredServices where await link.isServiceOff(service) { wiredLeft.append(service) }
        pending.wifiInterfaces = wifiLeft
        pending.wiredServices = wiredLeft
        write(pending)
        return pending.isEmpty ? nil : pending
    }

    private static func union(_ existing: [String]?, _ new: [String]) -> [String] {
        (existing ?? []) + new.filter { !(existing ?? []).contains($0) }
    }
}
