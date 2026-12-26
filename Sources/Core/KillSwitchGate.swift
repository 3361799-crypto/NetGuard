import Foundation

enum ViolationKey {
    static let ipv6Egress = "ipv6_egress_leak"
    static let dnsECS = "dns_ecs_leak"
    static let webRTC = "webrtc_leak"
    static let cnEgress = "cn_egress"
    static let countryMismatch = "country_mismatch"
    static let strictPrefix = "strict_"
    static let probesFailed = "probes_failed"
}

struct Violation: Equatable, Codable, Sendable {
    let key: String
    let title: String
    let detail: String
}

/// 单个检测维度在本轮扫描里的结论。`unknown` 表示没测或测不出来，既不算命中也不算恢复。
enum Signal: Equatable, Sendable {
    case hit(String)
    case clear
    case unknown
}

struct StrictSignal: Equatable, Sendable {
    let key: String
    let title: String
    let signal: Signal
}

struct LeakFacts: Equatable, Sendable {
    var ipv6Egress: Signal = .unknown
    var dnsECS: Signal = .unknown
    var webRTC: Signal = .unknown
    /// 受保护路径的出口国家；空数组表示未知。
    var egressCountries: [String] = []
    /// 只有开启严格模式才参与判断的本地推断。
    var strict: [StrictSignal] = []
    var probesFailed: Signal = .unknown
}

struct KillSwitchConfig: Equatable, Sendable {
    var enabled = false
    var countdownSeconds = 3
    var triggerOnCNEgress = true
    var lockedCountry = ""
    var strictMode = false
    var failClosed = false
}

/// Kill Switch 防误触闸门。纯值类型：时间由外部传入，不访问网络，也不启动任务。
struct KillSwitchGate: Sendable {
    static let requiredHits = 2
    static let recheckDelay: TimeInterval = 2
    static let suppressDuration: TimeInterval = 600
    static let cooldownDuration: TimeInterval = 20
    /// 两次命中间隔超过该值就不再算"连续"。
    static let hitLifetime: TimeInterval = 45

    enum Decision: Equatable, Sendable {
        case disabled
        case coolingDown(until: Date)
        case idle
        /// 第一次命中，应在 `after` 秒后复检。
        case recheck(Violation, after: TimeInterval)
        case trigger(Violation, countdown: Int)
    }

    private struct Streak: Sendable {
        var count: Int
        var lastHit: Date
    }

    private var streaks: [String: Streak] = [:]
    private var suppressedUntil: [String: Date] = [:]
    private(set) var cooldownUntil: Date?

    // MARK: - Evaluation

    mutating func evaluate(_ facts: LeakFacts, config: KillSwitchConfig, now: Date) -> Decision {
        guard config.enabled else {
            streaks.removeAll()
            return .disabled
        }
        if let until = cooldownUntil {
            if now < until {
                streaks.removeAll()
                return .coolingDown(until: until)
            }
            cooldownUntil = nil
        }
        suppressedUntil = suppressedUntil.filter { $0.value > now }
        streaks = streaks.filter { now.timeIntervalSince($0.value.lastHit) <= Self.hitLifetime }

        let rules = Self.rules(facts, config: config)
        let activeKeys = Set(rules.map(\.key))
        streaks = streaks.filter { activeKeys.contains($0.key) }

        var trigger: Violation?
        var recheck: Violation?
        for rule in rules {
            switch rule.signal {
            case .clear:
                streaks[rule.key] = nil
            case .unknown:
                // 复检没有得到结论：保留已有命中并继续复检，直到命中过期。
                if streaks[rule.key] != nil {
                    recheck = recheck ?? Violation(key: rule.key, title: rule.title, detail: "复检未得到结论，稍后重试")
                }
            case .hit(let detail):
                guard suppressedUntil[rule.key] == nil else {
                    streaks[rule.key] = nil
                    continue
                }
                let count = (streaks[rule.key]?.count ?? 0) + 1
                streaks[rule.key] = Streak(count: count, lastHit: now)
                let violation = Violation(key: rule.key, title: rule.title, detail: detail)
                if count >= Self.requiredHits {
                    trigger = trigger ?? violation
                } else {
                    recheck = recheck ?? violation
                }
            }
        }

        if let trigger {
            streaks.removeAll()
            return .trigger(trigger, countdown: max(0, config.countdownSeconds))
        }
        if let recheck { return .recheck(recheck, after: Self.recheckDelay) }
        return .idle
    }

    // MARK: - Transitions

    /// 用户取消倒计时：同一违规 10 分钟内不再触发，并进入 20 秒冷却。
    mutating func userCancelled(_ key: String, now: Date) {
        suppressedUntil[key] = now.addingTimeInterval(Self.suppressDuration)
        beginCooldown(now: now)
    }

    /// 恢复网络后给 Wi-Fi 与代理客户端留出重连时间。
    mutating func beginCooldown(now: Date) {
        cooldownUntil = now.addingTimeInterval(Self.cooldownDuration)
        streaks.removeAll()
    }

    func isSuppressed(_ key: String, now: Date) -> Bool {
        guard let until = suppressedUntil[key] else { return false }
        return until > now
    }

    // MARK: - Rules

    private struct Rule {
        let key: String
        let title: String
        let signal: Signal
    }

    /// 按优先级排列。
    private static func rules(_ facts: LeakFacts, config: KillSwitchConfig) -> [Rule] {
        var rules = [
            Rule(key: ViolationKey.ipv6Egress, title: "IPv6 直连泄露", signal: facts.ipv6Egress),
            Rule(key: ViolationKey.webRTC, title: "WebRTC 真实地址泄露", signal: facts.webRTC),
            Rule(key: ViolationKey.dnsECS, title: "DNS / ECS 泄露", signal: facts.dnsECS),
        ]
        let locked = validatedCountry(config.lockedCountry)
        let countries = facts.egressCountries.compactMap(validatedCountry)

        if config.triggerOnCNEgress, locked != "CN" {
            let signal: Signal = countries.isEmpty ? .unknown
                : countries.contains("CN") ? .hit("出口已回落到中国大陆直连") : .clear
            rules.append(Rule(key: ViolationKey.cnEgress, title: "出口回落国内直连", signal: signal))
        }
        if let locked {
            let signal: Signal
            if countries.isEmpty {
                signal = .unknown
            } else if let other = countries.first(where: { $0 != locked }) {
                signal = .hit("当前出口 \(other)，锁定国家为 \(locked)")
            } else {
                signal = .clear
            }
            rules.append(Rule(key: ViolationKey.countryMismatch, title: "出口国家不符", signal: signal))
        }
        if config.strictMode {
            rules += facts.strict.map { Rule(key: $0.key, title: $0.title, signal: $0.signal) }
        }
        if config.failClosed {
            rules.append(Rule(key: ViolationKey.probesFailed, title: "出口无法验证", signal: facts.probesFailed))
        }
        return rules
    }

    // MARK: - Country codes

    private static let isoCountries: Set<String> = Set(
        Locale.Region.isoRegions.map(\.identifier).filter { code in
            code.count == 2 && code.unicodeScalars.allSatisfy { ("A"..."Z").contains($0) }
        }
    )

    /// 返回规范化的两位 ISO 国家代码；无效输入（`UK`、`USA`、空串）返回 nil，相应规则不会生效。
    static func validatedCountry(_ raw: String) -> String? {
        let code = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return isoCountries.contains(code) ? code : nil
    }
}
