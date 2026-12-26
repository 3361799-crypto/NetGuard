import AppKit
import SwiftUI

@main
struct NetGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        MenuBarExtra {
            MenuBarPanel(state: .shared, killSwitch: AppState.shared.killSwitch, settings: AppState.shared.settings)
        } label: {
            MenuBarLabel(state: .shared, killSwitch: AppState.shared.killSwitch, settings: AppState.shared.settings)
        }
        .menuBarExtraStyle(.window)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let dashboard = DashboardWindowController()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let state = AppState.shared
        state.openDashboard = { [dashboard] in dashboard.show() }
        state.start()
        if state.settings.openDashboardAtLaunch { dashboard.show() }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        dashboard.show()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// 断网状态下退出容易让人找不到"网络为什么没了"，先确认。
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let killSwitch = AppState.shared.killSwitch
        guard killSwitch.phase.isHoldingNetwork else { return .terminateNow }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "网络仍处于断开状态"
        alert.informativeText = "保持断网退出后，可重新打开 NetGuard 一键恢复，或在系统设置中手动打开网络。"
        alert.addButton(withTitle: "恢复网络并退出")
        alert.addButton(withTitle: "保持断网并退出")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            Task {
                await killSwitch.restore()
                // 恢复不完整时留在应用内，让用户看到剩余项目。
                sender.reply(toApplicationShouldTerminate: !killSwitch.phase.isHoldingNetwork)
            }
            return .terminateLater
        case .alertSecondButtonReturn: return .terminateNow
        default: return .terminateCancel
        }
    }
}

/// 仪表盘窗口由 AppKit 管理，以便精确控制激活策略：打开时显示 Dock 图标，关闭后只留在菜单栏。
@MainActor
final class DashboardWindowController: NSObject, NSWindowDelegate {
    private var window: NSWindow?

    func show() {
        NSApp.setActivationPolicy(.regular)
        let window = self.window ?? makeWindow()
        self.window = window
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        // 从 accessory 切换过来时，激活必须等到下一轮事件循环，否则主菜单不会响应。
        DispatchQueue.main.async { NSApp.activate(ignoringOtherApps: true) }
    }

    func windowWillClose(_ notification: Notification) {
        DispatchQueue.main.async { NSApp.setActivationPolicy(.accessory) }
    }

    private func makeWindow() -> NSWindow {
        let state = AppState.shared
        let window = NSWindow(contentViewController: NSHostingController(
            rootView: DashboardView(state: state, killSwitch: state.killSwitch)
        ))
        window.title = "NetGuard"
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.setContentSize(NSSize(width: 960, height: 700))
        window.center()
        window.setFrameAutosaveName("dashboard")
        return window
    }
}
