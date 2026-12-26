import Foundation
import UserNotifications

/// 系统通知。直接运行裸可执行文件时 `UNUserNotificationCenter.current()` 会抛出异常终止进程，因此只在 .app 包内启用。
@MainActor
final class NotificationService: NSObject {
    enum Category: String {
        case plain, countdown, engaged
    }

    private static let cancelAction = "cancelCountdown"
    private static let restoreAction = "restoreNetwork"

    static let isAvailable = Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil

    var onCancelCountdown: () -> Void = {}
    var onRestore: () -> Void = {}
    var onOpen: () -> Void = {}

    func activate() {
        guard Self.isAvailable else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.setNotificationCategories([
            UNNotificationCategory(
                identifier: Category.countdown.rawValue,
                actions: [UNNotificationAction(identifier: Self.cancelAction, title: "取消断网")],
                intentIdentifiers: []
            ),
            UNNotificationCategory(
                identifier: Category.engaged.rawValue,
                actions: [UNNotificationAction(identifier: Self.restoreAction, title: "一键恢复")],
                intentIdentifiers: []
            ),
        ])
    }

    func requestAuthorization() {
        guard Self.isAvailable else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// 相同 `id` 的通知会互相替换，避免堆积。
    func post(id: String, title: String, body: String, category: Category = .plain) {
        guard Self.isAvailable else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.categoryIdentifier = category.rawValue
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }
}

extension NotificationService: UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let action = response.actionIdentifier
        Task { @MainActor in
            switch action {
            case Self.cancelAction: self.onCancelCountdown()
            case Self.restoreAction: self.onRestore()
            case UNNotificationDefaultActionIdentifier: self.onOpen()
            default: break
            }
        }
        completionHandler()
    }
}
