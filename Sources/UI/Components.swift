import AppKit
import SwiftUI

extension Severity {
    var color: Color {
        switch self {
        case .ok: return .green
        case .info: return .secondary
        case .warning: return .orange
        case .critical: return .red
        }
    }
    var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .critical: return "xmark.octagon.fill"
        }
    }
}

extension OverallStatus {
    var nsColor: NSColor {
        switch self {
        case .safe: return .systemGreen
        case .attention: return .systemOrange
        case .danger: return .systemRed
        case .checking, .offline: return .systemGray
        }
    }
    var symbol: String {
        switch self {
        case .safe: return "checkmark.shield.fill"
        case .attention: return "exclamationmark.shield.fill"
        case .danger: return "xmark.shield.fill"
        case .checking: return "shield.lefthalf.filled"
        case .offline: return "shield.slash.fill"
        }
    }
}

/// 菜单栏图标、弹出面板与总览共用的状态标题。Kill Switch 的状态优先于检测结论：
/// 断网后上一轮的"安全"已经过时，不能继续显示。
struct Headline {
    let title: String
    let symbol: String
    let color: NSColor
    /// 检测结果是断网之前的，仅供参考。
    let isStale: Bool

    init(phase: KillSwitchPhase, status: OverallStatus) {
        isStale = phase.isHoldingNetwork
        switch phase {
        case .countdown: (title, symbol, color) = ("即将断网", "exclamationmark.shield.fill", .systemRed)
        case .disconnecting: (title, symbol, color) = ("断网中", "wifi.slash", .systemRed)
        case .engaged(let state): (title, symbol, color) = (state.isComplete ? "已断网" : "断网不完整", "wifi.slash", .systemRed)
        case .restoring: (title, symbol, color) = ("恢复中", "wifi.exclamationmark", .systemOrange)
        case .idle, .coolingDown: (title, symbol, color) = (status.label, status.symbol, status.nsColor)
        }
    }
}

struct Card<Content: View>: View {
    let title: String
    let symbol: String
    var trailing: AnyView?
    @ViewBuilder let content: Content

    init(_ title: String, symbol: String, trailing: AnyView? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.symbol = symbol
        self.trailing = trailing
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(title, systemImage: symbol).font(.headline)
                Spacer()
                trailing
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color(nsColor: .separatorColor).opacity(0.6)))
    }
}

struct Pill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .lineLimit(1)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .foregroundStyle(color)
            .background(color.opacity(0.14), in: Capsule())
            .fixedSize()
    }
}

struct InfoRow: View {
    let label: String
    let value: String
    var monospaced = false
    var severity: Severity?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).foregroundStyle(.secondary).frame(width: 110, alignment: .leading)
            Text(value)
                .font(monospaced ? .body.monospaced() : .body)
                .foregroundStyle(severity.map { $0 >= .warning ? $0.color : Color.primary } ?? Color.primary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }
}

struct IssueRow: View {
    let issue: Issue
    var showsAdvice = true
    var onOpen: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: issue.severity.symbol).foregroundStyle(issue.severity.color)
            VStack(alignment: .leading, spacing: 3) {
                Text(issue.title).fontWeight(.semibold)
                Text(issue.detail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(showsAdvice ? nil : 2)
                    .fixedSize(horizontal: false, vertical: true)
                if showsAdvice {
                    Text("建议：\(issue.advice)").font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            if let onOpen { Button("查看", action: onOpen).controlSize(.small) }
        }
    }
}

struct EmptyHint: View {
    let text: String
    var body: some View { Text(text).foregroundStyle(.secondary) }
}

// MARK: - 指标

struct Metric: Identifiable {
    let title: String
    let symbol: String
    let value: String
    let caption: String
    let severity: Severity
    let tab: DashboardTab
    var id: String { title }

    static func all(_ snapshot: DiagnosticsSnapshot) -> [Metric] {
        let egress = snapshot.egress
        let primary = egress?.primary
        let dns = Assessor.dnsVerdict(snapshot.dns, egress: egress)
        let webRTC = Assessor.webRTCVerdict(
            snapshot.webRTC, egress: egress, physicalIPv6: snapshot.local?.physicalGlobalIPv6 ?? []
        )
        let isDomestic = egress?.guardedCountries.contains("CN") == true
        return [
            Metric(
                title: "IPv4 出口", symbol: "globe.asia.australia",
                value: primary?.ip.map { "\(Flag.emoji(primary?.geo?.countryCode)) \($0)" } ?? (egress == nil ? "检测中…" : "未能获取"),
                caption: primary?.geo?.location ?? "—",
                severity: primary?.ip == nil ? .info : isDomestic ? .warning : .ok, tab: .egress
            ),
            Metric(
                title: "IPv6 出口", symbol: "6.circle",
                value: egress?.ipv6Status.label ?? "检测中…",
                caption: egress?.ipv6.ip ?? (egress == nil ? "—" : "没有可用的 IPv6 出口"),
                severity: egress?.ipv6Status.severity ?? .info, tab: .egress
            ),
            Metric(
                title: "DNS / ECS", symbol: "magnifyingglass.circle",
                value: snapshot.dns == nil ? "检测中…" : dns.short,
                caption: snapshot.dns.map { "Fake-IP \($0.fakeIPActive ? "已启用" : "未启用")" } ?? "—",
                severity: dns.severity, tab: .dns
            ),
            Metric(
                title: "WebRTC", symbol: "video",
                value: snapshot.webRTC == nil ? "检测中…" : webRTC.short,
                caption: snapshot.webRTC.map { "\($0.candidates.count) 个 ICE 候选" } ?? "—",
                severity: webRTC.severity, tab: .webRTC
            ),
        ]
    }
}

struct MetricTile: View {
    let metric: Metric
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Image(systemName: metric.symbol).foregroundStyle(.secondary)
                    Text(metric.title).foregroundStyle(.secondary)
                    Spacer(minLength: 0)
                    Circle().fill(metric.severity.color).frame(width: 7, height: 7)
                }
                .font(.caption)
                Text(metric.value).font(.callout.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.75)
                Text(metric.caption).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color(nsColor: .separatorColor).opacity(0.6)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(metric.title)：\(metric.value)（\(metric.severity.label)）")
    }
}

// MARK: - Kill Switch 横幅

struct KillSwitchBanner: View {
    @ObservedObject var killSwitch: KillSwitchController
    /// 菜单面板底部已有恢复按钮，传 nil 以免重复。
    var restore: (() -> Void)?

    var body: some View {
        switch killSwitch.phase {
        case .idle:
            EmptyView()
        case .countdown(let violation, let remaining):
            banner(.red, "exclamationmark.shield.fill", "\(remaining) 秒后断网", "\(violation.title)：\(violation.detail)") {
                Button("取消断网") { killSwitch.cancelCountdown() }.buttonStyle(.borderedProminent).tint(.red)
            }
        case .disconnecting(let reason):
            banner(.red, "wifi.slash", "正在断网…", "\(reason)。如弹出管理员授权，用于断开有线网络。") {
                ProgressView().controlSize(.small)
            }
        case .engaged(let state) where state.isComplete:
            banner(.red, "wifi.slash", "已断网", engagedDetail(state)) { restoreButton }
        case .engaged(let state):
            banner(.orange, "exclamationmark.triangle.fill",
                   "断网不完整：\(state.residualInterfaces.joined(separator: "、")) 仍有网络", engagedDetail(state)) { restoreButton }
        case .restoring:
            banner(.orange, "arrow.clockwise", "正在恢复网络…", "等待网卡重新启用") {
                ProgressView().controlSize(.small)
            }
        case .coolingDown(let until):
            banner(.green, "timer", "冷却中", "等待 Wi-Fi 与代理客户端重连，期间不会触发断网。") {
                if until > Date() {
                    Text(timerInterval: Date()...until, countsDown: true).monospacedDigit().foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder private var restoreButton: some View {
        if let restore { Button("一键恢复", action: restore).buttonStyle(.borderedProminent) }
    }

    private func engagedDetail(_ state: KillSwitchPhase.Engaged) -> String {
        (["原因：\(state.reason)（\(state.since.formatted(date: .omitted, time: .shortened))）"] + state.notes).joined(separator: "；")
    }

    private func banner<Trailing: View>(
        _ color: Color, _ symbol: String, _ title: String, _ detail: String, @ViewBuilder trailing: () -> Trailing
    ) -> some View {
        HStack(spacing: 10) {
            Image(systemName: symbol).font(.title3).foregroundStyle(color)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.semibold)
                Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            trailing()
        }
        .padding(10)
        .background(color.opacity(0.13), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(color.opacity(0.45)))
    }
}
