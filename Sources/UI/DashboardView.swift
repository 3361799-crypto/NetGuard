import SwiftUI

struct DashboardView: View {
    @ObservedObject var state: AppState
    @ObservedObject var killSwitch: KillSwitchController

    var body: some View {
        NavigationSplitView {
            List(DashboardTab.allCases, selection: $state.selectedTab) { tab in
                Label(tab.title, systemImage: tab.symbol).tag(tab)
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 205, max: 260)
        } detail: {
            VStack(spacing: 0) {
                if killSwitch.phase != .idle {
                    KillSwitchBanner(killSwitch: killSwitch, restore: state.restoreNetwork)
                        .padding([.horizontal, .top], 20)
                }
                titleBar
                ScrollView {
                    content.padding([.horizontal, .bottom], 20)
                }
            }
            .frame(minWidth: 580, maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 820, minHeight: 560)
    }

    private var tab: DashboardTab { state.selectedTab ?? .overview }

    private var titleBar: some View {
        HStack(spacing: 10) {
            Text(tab.title).font(.title2.bold())
            Spacer()
            if state.isScanning { ProgressView().controlSize(.small) }
            Button { state.requestScan(.manual) } label: { Label("重新检测", systemImage: "arrow.clockwise") }
                .keyboardShortcut("r")
                .disabled(state.isScanning || killSwitch.phase.isHoldingNetwork)
            Button(action: state.copyReport) {
                Label(state.reportCopied ? "已复制" : "复制报告", systemImage: state.reportCopied ? "checkmark" : "doc.on.doc")
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    @ViewBuilder private var content: some View {
        switch tab {
        case .overview: OverviewTab(state: state, killSwitch: killSwitch)
        case .egress: EgressTab(egress: state.snapshot.egress)
        case .dns: DNSTab(dns: state.snapshot.dns, egress: state.snapshot.egress, local: state.snapshot.local)
        case .local: LocalTab(local: state.snapshot.local)
        case .webRTC: WebRTCTab(snapshot: state.snapshot)
        case .settings: SettingsTab(state: state, settings: state.settings, history: state.history)
        }
    }
}

// MARK: - 总览

struct OverviewTab: View {
    @ObservedObject var state: AppState
    @ObservedObject var killSwitch: KillSwitchController

    private var headline: Headline { Headline(phase: killSwitch.phase, status: state.assessment.status) }

    var body: some View {
        VStack(spacing: 14) {
            HStack(spacing: 22) {
                ScoreRing(score: ringScore, color: Color(nsColor: headline.color))
                VStack(alignment: .leading, spacing: 6) {
                    Text(headline.title).font(.title.bold()).foregroundStyle(Color(nsColor: headline.color))
                    Text(summary).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if let date = state.snapshot.completedAt {
                        Text("上次检测 \(date.formatted(date: .omitted, time: .standard))").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            .padding(.vertical, 4)

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 2), spacing: 10) {
                ForEach(Metric.all(state.snapshot)) { metric in
                    MetricTile(metric: metric) { state.selectedTab = metric.tab }
                }
            }
            .opacity(headline.isStale ? 0.5 : 1)

            Card("问题与建议", symbol: "lightbulb") {
                if state.snapshot.completedAt == nil {
                    EmptyHint(text: "正在检测，请稍候…")
                } else if state.assessment.status == .offline {
                    EmptyHint(text: "没有可用的网络连接。")
                } else if state.assessment.issues.isEmpty {
                    Label("未发现问题", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                } else {
                    ForEach(state.assessment.issues) { issue in
                        if issue != state.assessment.issues.first { Divider() }
                        IssueRow(issue: issue) { state.selectedTab = issue.tab }
                    }
                }
            }
        }
    }

    /// 没有有效结论时不显示分数。
    private var ringScore: Int? {
        guard !headline.isStale else { return nil }
        switch state.assessment.status {
        case .checking, .offline: return nil
        case .safe, .attention, .danger: return state.assessment.score
        }
    }

    private var summary: String {
        if headline.isStale { return "网络由 Kill Switch 控制，下方为断网前的检测结果。" }
        let critical = state.assessment.issues.filter { $0.severity == .critical }.count
        let warnings = state.assessment.issues.filter { $0.severity == .warning }.count
        switch state.assessment.status {
        case .checking: return "正在检测出口、DNS、WebRTC 与本地路由。"
        case .offline: return "物理网卡没有可用地址，且所有出口探针均失败。"
        case .safe: return "出口、DNS 与 WebRTC 均未发现泄露。"
        case .attention: return "未确认泄露，但有 \(warnings) 项需要留意。"
        case .danger: return "发现 \(critical) 项严重问题\(warnings > 0 ? "，另有 \(warnings) 项警告" : "")。"
        }
    }
}

struct ScoreRing: View {
    let score: Int?
    let color: Color

    var body: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.18), lineWidth: 11)
            Circle()
                .trim(from: 0, to: CGFloat(score ?? 0) / 100)
                .stroke(color, style: StrokeStyle(lineWidth: 11, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.easeOut(duration: 0.4), value: score)
            VStack(spacing: 0) {
                Text(score.map(String.init) ?? "—")
                    .font(.system(size: 32, weight: .bold, design: .rounded)).monospacedDigit()
                Text("健康分").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: 112, height: 112)
        .padding(6)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(score.map { "健康分 \($0)" } ?? "暂无健康分")
    }
}
