import AppKit
import Combine
import Foundation

enum ScanReason: Equatable {
    case launch, manual, periodic, networkChange, rulesChanged, afterCooldown
    case recheck(String)
}

/// 应用协调器：调度扫描、汇总结论、把事实送入 Kill Switch 闸门。
@MainActor
final class AppState: ObservableObject {
    static let shared = AppState()

    let settings: AppSettings
    let history: HistoryStore
    let killSwitch: KillSwitchController
    let notifications = NotificationService()

    @Published private(set) var snapshot = DiagnosticsSnapshot()
    @Published private(set) var assessment = Assessment()
    @Published private(set) var isScanning = false
    @Published private(set) var reportCopied = false
    @Published var selectedTab: DashboardTab? = .overview

    var openDashboard: () -> Void = {}

    private var watcher: SystemNetworkWatcher?
    private var pollTask: Task<Void, Never>?
    private var recheckTask: Task<Void, Never>?
    private var queuedReason: ScanReason?
    private var networkGeneration = 0
    private var discardedScans = 0
    private var lastEgressIP: String?
    private var knownIssues: [String: String] = [:]
    private var lastGateConfig: KillSwitchConfig
    private var subscriptions = Set<AnyCancellable>()

    init(settings: AppSettings? = nil, history: HistoryStore? = nil, killSwitch: KillSwitchController? = nil) {
        let settings = settings ?? AppSettings()
        self.settings = settings
        self.history = history ?? HistoryStore()
        self.killSwitch = killSwitch ?? KillSwitchController()
        lastGateConfig = settings.gateConfig
        wireKillSwitch()
        wireSettings()
    }

    func start() {
        notifications.onCancelCountdown = { [weak self] in self?.killSwitch.cancelCountdown() }
        notifications.onRestore = { [weak self] in self?.restoreNetwork() }
        notifications.onOpen = { [weak self] in self?.openDashboard() }
        notifications.activate()
        if settings.notificationsEnabled { notifications.requestAuthorization() }

        let watcher = SystemNetworkWatcher { [weak self] in
            Task { @MainActor in self?.networkDidChange() }
        }
        watcher.start()
        self.watcher = watcher
        restartPolling()

        Task {
            // 必须先处理恢复日志：若仍处于断网状态，扫描没有意义。
            await killSwitch.recoverIfNeeded()
            requestScan(.launch)
        }
    }

    // MARK: - 触发源

    private func networkDidChange() {
        networkGeneration += 1
        if killSwitch.phase.isHoldingNetwork {
            Task {
                await killSwitch.networkChangedWhileEngaged()
                snapshot.local = await LocalDiagnosticsService.collect()
            }
        } else {
            requestScan(.networkChange)
        }
    }

    private func restartPolling() {
        pollTask?.cancel()
        pollTask = nil
        let minutes = settings.pollMinutes
        guard minutes > 0 else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(minutes) * 60_000_000_000)
                guard !Task.isCancelled else { return }
                self?.requestScan(.periodic)
            }
        }
    }

    // MARK: - 扫描

    /// 同一时间只运行一次扫描；期间的新请求合并为结束后再跑一次。
    func requestScan(_ reason: ScanReason) {
        guard !killSwitch.phase.isHoldingNetwork else { return }
        guard !isScanning else {
            queuedReason = reason
            return
        }
        recheckTask?.cancel()
        recheckTask = nil
        isScanning = true
        Task {
            await performScan(reason)
            isScanning = false
            if let next = queuedReason {
                queuedReason = nil
                requestScan(next)
            }
        }
    }

    private func performScan(_ reason: ScanReason) async {
        let generation = networkGeneration
        var fresh = DiagnosticsSnapshot()

        let local = await LocalDiagnosticsService.collect()
        fresh.local = local
        snapshot.local = local

        // 复检只关心触发项，跳过较慢的 WebRTC 与延迟测试，除非触发项本身就是 WebRTC。
        let isRecheck: Bool
        let includeWebRTC: Bool
        if case .recheck(let key) = reason {
            isRecheck = true
            includeWebRTC = key == ViolationKey.webRTC || key == ViolationKey.strictPrefix + "webrtc"
        } else {
            isRecheck = false
            includeWebRTC = true
        }

        async let egressResult = IPEgressService.shared.probe(local: local)
        async let dnsResult = DNSLeakService.probe(proxy: local.proxy.curlProxy)
        async let webRTCResult = gatherWebRTC(includeWebRTC)
        if !isRecheck {
            Task { snapshot.connectivity = await ConnectivityService.measure(local: local) }
        }

        let egress = await egressResult
        fresh.egress = egress
        snapshot.egress = egress
        let dns = await dnsResult
        fresh.dns = dns
        snapshot.dns = dns
        if var webRTC = await webRTCResult {
            for address in webRTC.publicAddresses {
                webRTC.geo[address] = await GeoIPService.shared.lookup(address, depth: .quick, proxy: local.proxy.curlProxy)
            }
            fresh.webRTC = webRTC
            snapshot.webRTC = webRTC
        }

        // 扫描期间已被切断网络（例如手动紧急断网）：结果混杂了断网前后的状态，作废。
        guard !killSwitch.phase.isHoldingNetwork else { return }

        snapshot.completedAt = Date()
        assessment = Assessor.assess(snapshot)
        recordChanges()

        // 扫描期间网络发生变化时，各探针看到的可能是不同网络，不能用来触发断网；
        // 变化事件已经排队了新一轮扫描。最多连续放弃两次，防止网络抖动让保护失效。
        if generation != networkGeneration, discardedScans < 2 {
            discardedScans += 1
            return
        }
        discardedScans = 0
        killSwitch.ingest(Assessor.facts(from: fresh), config: settings.gateConfig)
    }

    private func gatherWebRTC(_ enabled: Bool) async -> WebRTCReport? {
        enabled ? await WebRTCProbeService.shared.gather() : nil
    }

    private func recordChanges() {
        if let egress = snapshot.egress, let ip = egress.primary.ip, ip != lastEgressIP {
            let place = egress.primary.geo?.location ?? "位置未知"
            if let previous = lastEgressIP {
                history.add(.info, "出口 IP 变更", "\(previous) → \(ip) · \(place)")
            } else {
                history.add(.info, "当前出口 IP", "\(ip) · \(place)")
            }
            lastEgressIP = ip
        }

        let current = assessment.issues.filter { $0.severity >= .warning }
        for issue in current where knownIssues[issue.id] == nil {
            history.add(issue.severity, issue.title, issue.detail)
            if issue.severity == .critical {
                notify(id: "issue." + issue.id, title: issue.title, body: issue.detail)
            }
        }
        let currentIDs = Set(current.map(\.id))
        for (id, title) in knownIssues where !currentIDs.contains(id) {
            history.add(.ok, "不再检出：\(title)")
        }
        knownIssues = Dictionary(current.map { ($0.id, $0.title) }, uniquingKeysWith: { first, _ in first })
    }

    // MARK: - Kill Switch

    private func wireKillSwitch() {
        killSwitch.includeWired = { [weak self] in self?.settings.includeWired ?? false }
        killSwitch.onRecheckNeeded = { [weak self] violation, delay in
            guard let self else { return }
            self.recheckTask?.cancel()
            self.recheckTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                guard !Task.isCancelled, let self else { return }
                // 先清空句柄：requestScan 会取消 recheckTask，而此刻正运行在其中。
                self.recheckTask = nil
                self.requestScan(.recheck(violation.key))
            }
        }
        killSwitch.onCooldownEnded = { [weak self] in self?.requestScan(.afterCooldown) }
        killSwitch.onNotice = { [weak self] in self?.handle($0) }
    }

    private func handle(_ notice: KillSwitchController.Notice) {
        switch notice {
        case .countdown(let violation, let seconds):
            history.add(.critical, "即将断网：\(violation.title)", violation.detail)
            notify(id: "killSwitch", title: "\(seconds) 秒后断网", body: "\(violation.title)：\(violation.detail)", category: .countdown)
        case .engaged(let state):
            let residual = state.residualInterfaces.joined(separator: "、")
            let detail = ([state.reason] + (state.isComplete ? [] : ["仍有网络的网卡：\(residual)"]) + state.notes).joined(separator: "；")
            let title = state.isComplete ? "Kill Switch 已断网" : "断网不完整"
            history.add(.critical, title, detail)
            notify(id: "killSwitch", title: title, body: detail, category: .engaged)
        case .recovered(let state):
            history.add(.warning, "检测到未恢复的断网", "原因：\(state.reason)")
            openDashboard()
        case .restored:
            history.add(.ok, "网络已恢复", "进入 20 秒冷却，等待 Wi-Fi 与代理重连")
        case .restoreIncomplete(let remaining):
            history.add(.warning, "网络未完全恢复", remaining.joined(separator: "、"))
        case .cancelled(let violation):
            history.add(.warning, "已取消断网", "\(violation.title)：10 分钟内不再因此触发")
        }
    }

    /// 开启总开关前，若当前状态会立即触发断网，先请用户确认。
    func setKillSwitchEnabled(_ enabled: Bool) {
        guard enabled != settings.killSwitchEnabled else { return }
        if enabled {
            var config = settings.gateConfig
            config.enabled = true
            var preview = KillSwitchGate()
            if case .recheck(let violation, _) = preview.evaluate(Assessor.facts(from: snapshot), config: config, now: Date()),
               !confirmImmediateTrigger(violation) {
                objectWillChange.send()
                return
            }
        }
        settings.killSwitchEnabled = enabled
        history.add(.info, enabled ? "已开启 Kill Switch" : "已关闭 Kill Switch")
        if enabled {
            requestScan(.rulesChanged)
        } else {
            killSwitch.masterDisabled()
        }
    }

    private func confirmImmediateTrigger(_ violation: Violation) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "开启后很快就会断网"
        alert.informativeText = "当前已检测到「\(violation.title)」：\(violation.detail)。\n复检确认后，Kill Switch 会切断网络。"
        alert.addButton(withTitle: "仍然开启")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn
    }

    func restoreNetwork() {
        Task { await killSwitch.restore() }
    }

    // MARK: - 设置与报告

    private func wireSettings() {
        settings.$pollMinutes.dropFirst().removeDuplicates()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.restartPolling() }
            .store(in: &subscriptions)
        settings.$notificationsEnabled.dropFirst().filter { $0 }
            .sink { [weak self] _ in self?.notifications.requestAuthorization() }
            .store(in: &subscriptions)
        // 修改触发规则后重新评估；防抖以等待国家代码输入完成。
        settings.objectWillChange
            .debounce(for: .seconds(1.5), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                let config = self.settings.gateConfig
                let changed = config != self.lastGateConfig
                self.lastGateConfig = config
                if changed, config.enabled { self.requestScan(.rulesChanged) }
            }
            .store(in: &subscriptions)
    }

    private func notify(id: String, title: String, body: String, category: NotificationService.Category = .plain) {
        guard settings.notificationsEnabled else { return }
        notifications.post(id: id, title: title, body: body, category: category)
    }

    func copyReport() {
        let text = ReportBuilder.markdown(snapshot: snapshot, assessment: assessment, killSwitchEnabled: settings.killSwitchEnabled)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        reportCopied = true
        Task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            reportCopied = false
        }
    }
}
