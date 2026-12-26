import SwiftUI

struct SettingsTab: View {
    @ObservedObject var state: AppState
    @ObservedObject var settings: AppSettings
    @ObservedObject var history: HistoryStore

    var body: some View {
        VStack(spacing: 14) {
            killSwitchCard
            rulesCard
            generalCard
            historyCard
        }
    }

    private var killSwitchCard: some View {
        Card("Kill Switch", symbol: "wifi.slash") {
            SettingToggle(
                title: "启用 Kill Switch",
                detail: "确认泄露后自动断网。需连续两次命中同一违规才会触发，默认关闭。",
                isOn: Binding(get: { settings.killSwitchEnabled }, set: { state.setKillSwitchEnabled($0) })
            )
            Divider()
            SettingPicker(title: "断网前倒计时", detail: "倒计时期间可取消；取消后同一违规 10 分钟内不再触发。",
                          selection: $settings.countdownSeconds, options: AppSettings.countdownOptions) { $0 == 0 ? "立即" : "\($0) 秒" }
            Divider()
            SettingToggle(
                title: "同时断开有线网络",
                detail: "包括以太网、USB 与雷雳网卡、iPhone 共享。每次断开和恢复都需要管理员密码，无人值守时无法完成。",
                isOn: $settings.includeWired
            )
        }
    }

    private var rulesCard: some View {
        Card("触发规则", symbol: "checklist") {
            Text("始终检查：IPv6 直连泄露、DNS / ECS 泄露、WebRTC 真实地址泄露。").foregroundStyle(.secondary)
            Divider()
            SettingToggle(title: "出口回落国内直连", detail: "受保护路径的出口归属中国大陆时触发。", isOn: $settings.triggerOnCNEgress)
            Divider()
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("锁定出口国家")
                    Text(lockedCountryHint).font(.caption).foregroundStyle(lockedCountryInvalid ? Color.red : Color.secondary)
                }
                Spacer()
                TextField("如 JP", text: $settings.lockedCountry)
                    .textFieldStyle(.roundedBorder).multilineTextAlignment(.center).frame(width: 80)
                    .accessibilityLabel("锁定出口国家代码")
            }
            Divider()
            SettingToggle(
                title: "严格模式",
                detail: "本地推断也可触发：公网 IPv6 路由绕过隧道、国内上游 DNS、WebRTC 出口不一致、代理与隧道均未启用。误触可能性更高。",
                isOn: $settings.strictMode
            )
            Divider()
            SettingToggle(title: "无法验证时断网", detail: "网卡在线但所有出口探针都失败时触发（fail-closed）。", isOn: $settings.failClosed)
        }
    }

    private var generalCard: some View {
        Card("监控与界面", symbol: "gearshape") {
            SettingPicker(title: "定时检测", detail: "网络、DNS 或代理变化时总会自动检测，不受此项影响。",
                          selection: $settings.pollMinutes, options: AppSettings.pollOptions) { $0 == 0 ? "关闭" : "每 \($0) 分钟" }
            Divider()
            SettingPicker(title: "菜单栏显示", detail: nil, selection: $settings.menuBarStyle, options: MenuBarStyle.allCases) { $0.label }
            Divider()
            SettingToggle(title: "系统通知", detail: "发现严重泄露或 Kill Switch 动作时通知。", isOn: $settings.notificationsEnabled)
            Divider()
            SettingToggle(title: "启动时打开仪表盘", detail: "关闭后仅在菜单栏运行。", isOn: $settings.openDashboardAtLaunch)
        }
    }

    private var historyCard: some View {
        Card("历史记录", symbol: "clock.arrow.circlepath",
             trailing: AnyView(Button("清空", action: history.clear).controlSize(.small).disabled(history.events.isEmpty))) {
            if history.events.isEmpty { EmptyHint(text: "暂无记录。") }
            LazyVStack(alignment: .leading, spacing: 10) {
                ForEach(history.events) { event in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: event.severity.symbol).foregroundStyle(event.severity.color)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.title)
                            if !event.detail.isEmpty {
                                Text(event.detail).font(.callout).foregroundStyle(.secondary)
                                    .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Spacer(minLength: 8)
                        Text(event.date.formatted(date: .numeric, time: .shortened))
                            .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                }
            }
        }
    }

    private var lockedCountryInvalid: Bool {
        !settings.lockedCountry.trimmingCharacters(in: .whitespaces).isEmpty
            && KillSwitchGate.validatedCountry(settings.lockedCountry) == nil
    }

    private var lockedCountryHint: String {
        if lockedCountryInvalid { return "不是有效的两位 ISO 国家代码，此规则不会生效（例如英国是 GB，不是 UK）。" }
        if let code = KillSwitchGate.validatedCountry(settings.lockedCountry) {
            let name = Locale(identifier: "zh_CN").localizedString(forRegionCode: code) ?? code
            return "\(Flag.emoji(code)) 出口不在\(name)时触发。"
        }
        return "留空则不限制。填写两位 ISO 代码，出口不符时触发。"
    }
}

struct SettingToggle: View {
    let title: String
    let detail: String
    @Binding var isOn: Bool

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 16)
            Toggle(title, isOn: $isOn).labelsHidden().toggleStyle(.switch).controlSize(.small)
        }
    }
}

struct SettingPicker<Value: Hashable>: View {
    let title: String
    let detail: String?
    @Binding var selection: Value
    let options: [Value]
    let label: (Value) -> String

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let detail {
                    Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 16)
            Picker(title, selection: $selection) {
                ForEach(options, id: \.self) { Text(label($0)).tag($0) }
            }
            .labelsHidden()
            .fixedSize()
        }
    }
}
