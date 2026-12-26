import AppKit
import SwiftUI

/// 菜单栏图标与文字。
struct MenuBarLabel: View {
    @ObservedObject var state: AppState
    @ObservedObject var killSwitch: KillSwitchController
    @ObservedObject var settings: AppSettings

    var body: some View {
        HStack(spacing: 4) {
            Image(nsImage: Self.symbol(headline.symbol, color: headline.color))
            if let text { Text(text) }
        }
    }

    private var headline: Headline { Headline(phase: killSwitch.phase, status: state.assessment.status) }

    private var text: String? {
        switch killSwitch.phase {
        case .countdown(_, let remaining): return "断网 \(remaining)s"
        case .disconnecting, .engaged, .restoring: return headline.title
        case .idle, .coolingDown: break
        }
        let primary = state.snapshot.egress?.primary
        let flag = Flag.emoji(primary?.geo?.countryCode)
        switch settings.menuBarStyle {
        case .iconOnly: return nil
        case .flagStatus: return "\(flag) \(state.assessment.status.label)"
        case .flagIP: return "\(flag) \(primary?.ip ?? state.assessment.status.label)"
        }
    }

    /// 菜单栏默认把符号渲染成单色模板；必须生成非模板图像才能保留颜色。
    private static func symbol(_ name: String, color: NSColor) -> NSImage {
        let configuration = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
            .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
        let image = NSImage(systemSymbolName: name, accessibilityDescription: "NetGuard")?
            .withSymbolConfiguration(configuration) ?? NSImage()
        image.isTemplate = false
        return image
    }
}

struct MenuBarPanel: View {
    @ObservedObject var state: AppState
    @ObservedObject var killSwitch: KillSwitchController
    @ObservedObject var settings: AppSettings

    @Environment(\.dismiss) private var dismiss

    private let columns = [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            KillSwitchBanner(killSwitch: killSwitch)
            LazyVGrid(columns: columns, spacing: 8) {
                ForEach(Metric.all(state.snapshot)) { metric in
                    MetricTile(metric: metric) { open(metric.tab) }
                }
            }
            .opacity(headline.isStale ? 0.5 : 1)
            if !headline.isStale { issues }
            Divider()
            killSwitchControls
            Divider()
            footer
        }
        .padding(14)
        .frame(width: 360)
    }

    private var headline: Headline { Headline(phase: killSwitch.phase, status: state.assessment.status) }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: headline.symbol)
                .font(.title2)
                .foregroundStyle(Color(nsColor: headline.color))
            VStack(alignment: .leading, spacing: 1) {
                Text("NetGuard · \(headline.title)").font(.headline)
                Text(subtitle).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if state.isScanning {
                ProgressView().controlSize(.small)
            } else {
                Button { state.requestScan(.manual) } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless)
                    .disabled(killSwitch.phase.isHoldingNetwork)
                    .help("重新检测")
                    .accessibilityLabel("重新检测")
            }
        }
    }

    private var subtitle: String {
        guard let date = state.snapshot.completedAt else { return "正在进行首次检测" }
        if headline.isStale { return "以下为断网前 \(date.formatted(date: .omitted, time: .shortened)) 的结果" }
        return "健康分 \(state.assessment.score) · \(date.formatted(date: .omitted, time: .shortened)) 更新"
    }

    @ViewBuilder private var issues: some View {
        let highlighted = state.assessment.issues.filter { $0.severity >= .warning }
        if !highlighted.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(highlighted.prefix(3)) { IssueRow(issue: $0, showsAdvice: false) }
                if highlighted.count > 3 {
                    Text("另有 \(highlighted.count - 3) 项，请在仪表盘查看").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var killSwitchControls: some View {
        HStack {
            Toggle(isOn: Binding(get: { settings.killSwitchEnabled }, set: { state.setKillSwitchEnabled($0) })) {
                Text("Kill Switch")
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            Spacer()
            if case .engaged = killSwitch.phase {
                Button("一键恢复", action: state.restoreNetwork).buttonStyle(.borderedProminent)
            } else {
                Button(role: .destructive) { killSwitch.emergencyDisconnect() } label: {
                    Label("紧急断网", systemImage: "wifi.slash")
                }
                .disabled(killSwitch.phase.isHoldingNetwork)
                .help("立即关闭 Wi-Fi\(settings.includeWired ? "与有线网络" : "")，无需开启 Kill Switch")
            }
        }
    }

    private var footer: some View {
        HStack {
            Button("打开完整仪表盘") { open(.overview) }.buttonStyle(.borderedProminent)
            Spacer()
            Button(state.reportCopied ? "已复制" : "复制报告", action: state.copyReport)
            Button("退出") { NSApp.terminate(nil) }
        }
    }

    private func open(_ tab: DashboardTab) {
        state.selectedTab = tab
        // 系统只在焦点切到其他应用时才收起面板；打开自己的窗口需要主动收起，否则会遮住仪表盘。
        dismiss()
        state.openDashboard()
    }
}
