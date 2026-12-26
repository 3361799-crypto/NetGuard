import Foundation
import Combine

enum MenuBarStyle: String, CaseIterable, Identifiable {
    case flagStatus, flagIP, iconOnly
    var id: String { rawValue }
    var label: String {
        switch self {
        case .flagStatus: return "国旗 + 状态"
        case .flagIP: return "国旗 + IP"
        case .iconOnly: return "仅图标"
        }
    }
}

@MainActor
final class AppSettings: ObservableObject {
    static let countdownOptions = [0, 3, 5]
    static let pollOptions = [0, 1, 5, 15, 30]

    private enum Key {
        static let killSwitch = "killSwitch.enabled"
        static let countdown = "killSwitch.countdown"
        static let cnEgress = "killSwitch.cnEgress"
        static let lockedCountry = "killSwitch.lockedCountry"
        static let strict = "killSwitch.strict"
        static let failClosed = "killSwitch.failClosed"
        static let wired = "killSwitch.includeWired"
        static let poll = "monitor.pollMinutes"
        static let menuBar = "ui.menuBarStyle"
        static let notifications = "ui.notifications"
        static let openAtLaunch = "ui.openDashboardAtLaunch"
    }

    private let defaults: UserDefaults

    @Published var killSwitchEnabled: Bool { didSet { defaults.set(killSwitchEnabled, forKey: Key.killSwitch) } }
    @Published var countdownSeconds: Int { didSet { defaults.set(countdownSeconds, forKey: Key.countdown) } }
    @Published var triggerOnCNEgress: Bool { didSet { defaults.set(triggerOnCNEgress, forKey: Key.cnEgress) } }
    @Published var lockedCountry: String { didSet { defaults.set(lockedCountry, forKey: Key.lockedCountry) } }
    @Published var strictMode: Bool { didSet { defaults.set(strictMode, forKey: Key.strict) } }
    @Published var failClosed: Bool { didSet { defaults.set(failClosed, forKey: Key.failClosed) } }
    @Published var includeWired: Bool { didSet { defaults.set(includeWired, forKey: Key.wired) } }
    @Published var pollMinutes: Int { didSet { defaults.set(pollMinutes, forKey: Key.poll) } }
    @Published var menuBarStyle: MenuBarStyle { didSet { defaults.set(menuBarStyle.rawValue, forKey: Key.menuBar) } }
    @Published var notificationsEnabled: Bool { didSet { defaults.set(notificationsEnabled, forKey: Key.notifications) } }
    @Published var openDashboardAtLaunch: Bool { didSet { defaults.set(openDashboardAtLaunch, forKey: Key.openAtLaunch) } }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        defaults.register(defaults: [
            Key.killSwitch: false,
            Key.countdown: 3,
            Key.cnEgress: true,
            Key.poll: 5,
            Key.notifications: true,
            Key.openAtLaunch: true,
        ])
        killSwitchEnabled = defaults.bool(forKey: Key.killSwitch)
        let countdown = defaults.integer(forKey: Key.countdown)
        countdownSeconds = Self.countdownOptions.contains(countdown) ? countdown : 3
        triggerOnCNEgress = defaults.bool(forKey: Key.cnEgress)
        lockedCountry = defaults.string(forKey: Key.lockedCountry) ?? ""
        strictMode = defaults.bool(forKey: Key.strict)
        failClosed = defaults.bool(forKey: Key.failClosed)
        includeWired = defaults.bool(forKey: Key.wired)
        let poll = defaults.integer(forKey: Key.poll)
        pollMinutes = Self.pollOptions.contains(poll) ? poll : 5
        menuBarStyle = MenuBarStyle(rawValue: defaults.string(forKey: Key.menuBar) ?? "") ?? .flagStatus
        notificationsEnabled = defaults.bool(forKey: Key.notifications)
        openDashboardAtLaunch = defaults.bool(forKey: Key.openAtLaunch)
    }

    var gateConfig: KillSwitchConfig {
        KillSwitchConfig(
            enabled: killSwitchEnabled,
            countdownSeconds: countdownSeconds,
            triggerOnCNEgress: triggerOnCNEgress,
            lockedCountry: lockedCountry,
            strictMode: strictMode,
            failClosed: failClosed
        )
    }
}
