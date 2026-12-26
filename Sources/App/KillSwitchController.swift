import Foundation
import Combine

enum KillSwitchPhase: Equatable {
    struct Engaged: Equatable {
        let reason: String
        let since: Date
        var residualInterfaces: [String]
        var notes: [String]
        var isComplete: Bool { residualInterfaces.isEmpty }
    }

    case idle
    case countdown(Violation, remaining: Int)
    case disconnecting(String)
    case engaged(Engaged)
    case restoring
    case coolingDown(until: Date)

    /// 网络由 Kill Switch 控制（正在断开、已断开或正在恢复）。
    var isHoldingNetwork: Bool {
        switch self {
        case .disconnecting, .engaged, .restoring: return true
        case .idle, .countdown, .coolingDown: return false
        }
    }
}

/// 把闸门决策转换为倒计时、断网、恢复与冷却。
@MainActor
final class KillSwitchController: ObservableObject {
    enum Notice {
        case countdown(Violation, seconds: Int)
        case engaged(KillSwitchPhase.Engaged)
        case restored
        case restoreIncomplete([String])
        case cancelled(Violation)
        case recovered(KillSwitchPhase.Engaged)
    }

    @Published private(set) var phase: KillSwitchPhase = .idle

    var onNotice: (Notice) -> Void = { _ in }
    var onRecheckNeeded: (Violation, TimeInterval) -> Void = { _, _ in }
    var onCooldownEnded: () -> Void = {}
    var includeWired: () -> Bool = { false }

    private let service: KillSwitchService
    private let tick: UInt64
    private var gate = KillSwitchGate()
    private var countdownTask: Task<Void, Never>?
    private var cooldownTask: Task<Void, Never>?

    /// `tick` 是倒计时每一"秒"的实际时长，仅供测试缩短。
    init(service: KillSwitchService = KillSwitchService(), tick: UInt64 = 1_000_000_000) {
        self.service = service
        self.tick = tick
    }

    // MARK: - 闸门

    func ingest(_ facts: LeakFacts, config: KillSwitchConfig, now: Date = Date()) {
        // 倒计时、断网、恢复期间不接受新的判定。
        switch phase {
        case .idle, .coolingDown: break
        case .countdown, .disconnecting, .engaged, .restoring: return
        }
        switch gate.evaluate(facts, config: config, now: now) {
        case .disabled, .idle, .coolingDown: break
        case .recheck(let violation, let delay): onRecheckNeeded(violation, delay)
        case .trigger(let violation, let seconds): startCountdown(violation, seconds: seconds)
        }
    }

    // MARK: - 倒计时

    private func startCountdown(_ violation: Violation, seconds: Int) {
        guard countdownTask == nil else { return }
        guard seconds > 0 else { return beginDisconnect(reason: violation.title) }

        phase = .countdown(violation, remaining: seconds)
        onNotice(.countdown(violation, seconds: seconds))
        countdownTask = Task { [weak self, tick] in
            for remaining in stride(from: seconds - 1, through: 0, by: -1) {
                try? await Task.sleep(nanoseconds: tick)
                guard !Task.isCancelled, let self else { return }
                if remaining > 0 { self.phase = .countdown(violation, remaining: remaining) }
            }
            guard !Task.isCancelled, let self else { return }
            // 只放弃句柄，绝不在这里 cancel：我们正运行在这个 Task 里，自我取消会连带中止后续断网命令。
            self.countdownTask = nil
            self.beginDisconnect(reason: violation.title)
        }
    }

    /// 用户点击取消：同一违规静默 10 分钟，并冷却 20 秒。
    func cancelCountdown() {
        guard case .countdown(let violation, _) = phase else { return }
        stopCountdown()
        gate.userCancelled(violation.key, now: Date())
        enterCooldown()
        onNotice(.cancelled(violation))
    }

    /// 总开关被关闭：撤销倒计时，不做静默。
    func masterDisabled() {
        guard case .countdown = phase else { return }
        stopCountdown()
        phase = .idle
    }

    private func stopCountdown() {
        countdownTask?.cancel()
        countdownTask = nil
    }

    // MARK: - 断网

    func emergencyDisconnect() {
        switch phase {
        case .disconnecting, .engaged, .restoring: return
        case .countdown: stopCountdown()
        case .idle, .coolingDown: break
        }
        beginDisconnect(reason: "手动紧急断网")
    }

    private func beginDisconnect(reason: String) {
        cooldownTask?.cancel()
        cooldownTask = nil
        phase = .disconnecting(reason)
        // 独立任务：不继承倒计时任务的取消状态。
        Task { await executeDisconnect(reason: reason) }
    }

    private func executeDisconnect(reason: String) async {
        let outcome = await service.disconnect(reason: reason, includeWired: includeWired())
        let state = KillSwitchPhase.Engaged(
            reason: reason, since: Date(), residualInterfaces: outcome.residualInterfaces, notes: outcome.notes
        )
        phase = .engaged(state)
        onNotice(.engaged(state))
    }

    // MARK: - 恢复

    func restore() async {
        guard case .engaged(var state) = phase else { return }
        phase = .restoring
        let outcome = await service.restore()
        guard outcome.isComplete else {
            state.residualInterfaces = service.residualInterfaces()
            state.notes = outcome.notes
            phase = .engaged(state)
            onNotice(.restoreIncomplete(outcome.remaining))
            return
        }
        gate.beginCooldown(now: Date())
        enterCooldown()
        onNotice(.restored)
    }

    /// 启动时调用：若上次在断网状态下退出、崩溃或重启，重新显示恢复横幅。
    func recoverIfNeeded() async {
        guard phase == .idle, let journal = await service.reconcile() else { return }
        let state = KillSwitchPhase.Engaged(
            reason: journal.reason,
            since: journal.createdAt,
            residualInterfaces: service.residualInterfaces(),
            notes: ["NetGuard 上次在断网状态下退出"]
        )
        phase = .engaged(state)
        onNotice(.recovered(state))
    }

    /// 断网期间网络状态变化：可能是用户从控制中心重新打开了 Wi-Fi，也可能是新接入了网线。
    func networkChangedWhileEngaged() async {
        guard case .engaged = phase else { return }
        let hadJournal = await service.journal != nil
        let journal = await service.reconcile()
        guard case .engaged(var state) = phase else { return }
        // 只有曾经完全断开、现在又全部恢复，才认定是用户主动恢复；断网不完整时必须保留警告。
        if state.isComplete, hadJournal, journal == nil {
            gate.beginCooldown(now: Date())
            enterCooldown()
            onNotice(.restored)
            return
        }
        state.residualInterfaces = service.residualInterfaces()
        if phase != .engaged(state) { phase = .engaged(state) }
    }

    // MARK: - 冷却

    private func enterCooldown() {
        guard let until = gate.cooldownUntil else { return }
        phase = .coolingDown(until: until)
        cooldownTask?.cancel()
        cooldownTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(0, until.timeIntervalSinceNow) * 1_000_000_000))
            guard !Task.isCancelled, let self, case .coolingDown = self.phase else { return }
            self.phase = .idle
            self.onCooldownEnded()
        }
    }
}
