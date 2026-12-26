import Foundation

enum DashboardTab: String, CaseIterable, Identifiable, Sendable {
    case overview, egress, dns, local, webRTC, settings
    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "总览"
        case .egress: return "IP 出口与纯净度"
        case .dns: return "DNS 与 ECS 泄露"
        case .local: return "本地网卡与路由"
        case .webRTC: return "WebRTC 与延迟"
        case .settings: return "历史与 Kill Switch"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "gauge"
        case .egress: return "globe.asia.australia"
        case .dns: return "magnifyingglass.circle"
        case .local: return "network"
        case .webRTC: return "video"
        case .settings: return "switch.2"
        }
    }
}

struct Issue: Identifiable, Equatable, Sendable {
    /// 稳定标识，用于历史记录去重。
    let id: String
    let severity: Severity
    let title: String
    let detail: String
    let advice: String
    let tab: DashboardTab
}

enum OverallStatus: Equatable, Sendable {
    case checking, safe, attention, danger, offline

    var label: String {
        switch self {
        case .checking: return "检测中"
        case .safe: return "安全"
        case .attention: return "需留意"
        case .danger: return "存在泄露"
        case .offline: return "无网络"
        }
    }
}

struct Assessment: Equatable, Sendable {
    var status: OverallStatus = .checking
    var score = 0
    var issues: [Issue] = []
}

/// 把原始探测结果转换成结论。全部是纯函数：不发请求，也不读全局状态。
enum Assessor {
    // MARK: - 单项判定

    static func dnsVerdict(_ dns: DNSReport?, egress: EgressReport?) -> DNSVerdict {
        guard let dns, dns.probesAnswered > 0, dns.nodes.contains(where: { $0.geo != nil }) else { return .unknown }
        let domestic = dns.domesticNodes
        guard !domestic.isEmpty else { return .overseas }
        let summary = domestic.map { "\($0.role == .ecs ? "ECS" : "NS") \($0.value)" }.joined(separator: "、")

        // dig 与终端走同一条系统路径，因此与系统路径的出口对比，而不是浏览器代理出口。
        guard let country = egress?.system.geo?.countryCode else {
            return .domesticInconclusive("解析经过国内节点（\(summary)），但出口国家未知")
        }
        if country == "CN" { return .domesticExpected }
        if dns.fakeIPActive {
            return .domesticInconclusive("代理的上游 DNS 位于国内（\(summary)）；Fake-IP 下网页域名通常由远端解析")
        }
        return .leak("出口在 \(country)，域名却经国内解析：\(summary)")
    }

    static func webRTCVerdict(_ report: WebRTCReport?, egress: EgressReport?, physicalIPv6: [String]) -> WebRTCVerdict {
        guard let report else { return .unknown("尚未检测") }
        switch report.completion {
        case .unsupported: return .unknown("系统 WebKit 未启用 WebRTC")
        case .failed(let reason): return .unknown("探测失败：\(reason)")
        case .timedOut where report.candidates.isEmpty: return .unknown("探测超时")
        case .complete, .timedOut: break
        }

        let addresses = report.publicAddresses
        if let direct = addresses.first(where: { IPAddressTools.isDirectIPv6(egress: $0, physical: physicalIPv6) }) {
            return .leak("网页可获取本机公网 IPv6 \(direct)")
        }
        guard !addresses.isEmpty else { return .noPublicAddress }
        guard let egress else { return .unknown("缺少出口信息，无法比对") }

        let known = Set([egress.system.ip, egress.proxy?.ip, egress.ipv6.ip].compactMap { $0 }
            + egress.system.distinctIPs + (egress.proxy?.distinctIPs ?? []) + egress.ipv6.distinctIPs)
        let guardedOverseas = !egress.guardedCountries.isEmpty && !egress.guardedCountries.contains("CN")
        var mismatch: String?

        for address in addresses {
            // 只开系统代理时，系统路径出口就是真实地址；此时匹配它恰恰说明 WebRTC 绕过了代理。
            let isUnproxiedExit = !egress.tunnelActive && egress.pathsDisagree && address == egress.system.ip
            if known.contains(address), !isUnproxiedExit { continue }

            if isUnproxiedExit { return .leak("WebRTC 绕过系统代理，暴露真实地址 \(address)") }
            if guardedOverseas, report.geo[address]?.isChina == true {
                return .leak("STUN 返回中国大陆地址 \(address)，与代理出口不符")
            }
            if let domestic = egress.domesticView, address == domestic, address != egress.primary.ip {
                return .leak("STUN 地址 \(address) 与国内站点看到的真实出口一致")
            }
            mismatch = mismatch ?? address
        }
        if let mismatch { return .mismatch("STUN 地址 \(mismatch) 与网页出口不同") }
        return .matchesEgress
    }

    // MARK: - Kill Switch 事实

    /// `fresh` 只包含本轮真正完成的探测，未探测的维度保持 `unknown`。
    static func facts(from fresh: DiagnosticsSnapshot) -> LeakFacts {
        var facts = LeakFacts()
        let egress = fresh.egress
        let local = fresh.local

        if let egress {
            switch egress.ipv6Status {
            case .directLeak(let reason): facts.ipv6Egress = .hit(reason)
            case .proxied: facts.ipv6Egress = .clear
            case .unavailable:
                // 只有 IPv4 可用时，IPv6 探测失败才说明"已阻断"；全部失败时无法下结论。
                facts.ipv6Egress = egress.allFailed ? .unknown : .clear
            }
            facts.egressCountries = egress.guardedCountries
            if let local, local.hasPhysicalLink {
                facts.probesFailed = egress.allFailed ? .hit("物理网卡在线，但所有出口探针均失败") : .clear
            }
        }

        switch dnsVerdict(fresh.dns, egress: egress) {
        case .leak(let reason): facts.dnsECS = .hit(reason)
        case .overseas, .domesticExpected: facts.dnsECS = .clear
        case .domesticInconclusive(let reason):
            facts.strict.append(StrictSignal(key: ViolationKey.strictPrefix + "dns", title: "国内上游 DNS", signal: .hit(reason)))
        case .unknown: break
        }

        switch webRTCVerdict(fresh.webRTC, egress: egress, physicalIPv6: local?.physicalGlobalIPv6 ?? []) {
        case .leak(let reason): facts.webRTC = .hit(reason)
        case .matchesEgress, .noPublicAddress: facts.webRTC = .clear
        case .mismatch(let reason):
            facts.webRTC = .clear
            facts.strict.append(StrictSignal(key: ViolationKey.strictPrefix + "webrtc", title: "WebRTC 出口不一致", signal: .hit(reason)))
        case .unknown: break
        }

        if let local {
            let exposed = local.interfacesWithGlobalIPv6.map(\.name)
            let v6Bypass = local.ipv6Routes.bypassInterfaces
            let v6Risk = !exposed.isEmpty && !v6Bypass.isEmpty
            facts.strict.append(StrictSignal(
                key: ViolationKey.strictPrefix + "ipv6_route", title: "IPv6 路由绕过隧道",
                signal: v6Risk ? .hit("\(exposed.joined(separator: "、")) 持有公网 IPv6，且路由未被隧道接管") : .clear
            ))
            facts.strict.append(StrictSignal(
                key: ViolationKey.strictPrefix + "unprotected", title: "代理与隧道均未启用",
                signal: !local.isProtected && local.hasPhysicalLink ? .hit("未发现系统代理或接管流量的隧道") : .clear
            ))
        }
        return facts
    }

    // MARK: - 总体评估

    static func assess(_ snapshot: DiagnosticsSnapshot) -> Assessment {
        guard let local = snapshot.local, let egress = snapshot.egress else { return Assessment() }
        if !local.hasPhysicalLink, egress.allFailed {
            return Assessment(status: .offline, score: 0, issues: [])
        }

        var issues = egressIssues(egress, local: local)
        issues += dnsIssues(snapshot.dns, egress: egress, local: local)
        issues += webRTCIssues(snapshot.webRTC, egress: egress, local: local)
        issues += localIssues(local, egress: egress)
        // 稳定排序：严重程度优先，同级保持检测顺序。
        issues = issues.enumerated()
            .sorted { ($0.element.severity.rawValue, -$0.offset) > ($1.element.severity.rawValue, -$1.offset) }
            .map(\.element)

        let penalty = issues.reduce(0) { total, issue in
            switch issue.severity {
            case .critical: return total + 35
            case .warning: return total + 12
            case .info: return total + 3
            case .ok: return total
            }
        }
        let worst = issues.map(\.severity).max() ?? .ok
        let status: OverallStatus = worst == .critical ? .danger : worst == .warning ? .attention : .safe
        // 出口无法验证时不能给出高分。
        let ceiling = egress.allFailed ? 40 : 100
        return Assessment(status: status, score: min(ceiling, max(0, 100 - penalty)), issues: issues)
    }

    private static func egressIssues(_ egress: EgressReport, local: LocalDiagnostics) -> [Issue] {
        var issues: [Issue] = []
        if egress.allFailed {
            issues.append(Issue(
                id: "egress_failed", severity: .warning, title: "无法验证出口",
                detail: "所有出口探针均失败，当前状态未知，并不代表安全。",
                advice: "检查代理客户端是否运行、节点是否可用，然后重新检测。", tab: .egress))
        }
        if case .directLeak(let reason) = egress.ipv6Status {
            issues.append(Issue(
                id: ViolationKey.ipv6Egress, severity: .critical, title: "IPv6 直连泄露", detail: reason,
                advice: "在代理客户端启用 IPv6 接管，或在「系统设置 › 网络 › 详细信息 › TCP/IP」中将 IPv6 设为「仅本地链接」。", tab: .egress))
        }
        if egress.guardedCountries.contains("CN") {
            issues.append(Issue(
                id: ViolationKey.cnEgress, severity: local.isProtected ? .critical : .warning,
                title: "出口位于中国大陆",
                detail: local.isProtected ? "已启用代理或隧道，但出口仍是国内地址。" : "未检测到代理或隧道，流量正在直连。",
                advice: "确认代理客户端已连接，且当前节点与规则符合预期。", tab: .egress))
        }
        if egress.pathsDisagree {
            let system = egress.system.ip ?? "—", proxy = egress.proxy?.ip ?? "—"
            issues.append(Issue(
                id: "path_mismatch", severity: egress.tunnelActive ? .info : .warning, title: "浏览器与终端出口不一致",
                detail: "系统代理出口 \(proxy)，终端 / TUN 出口 \(system)。",
                advice: egress.tunnelActive
                    ? "两条路径命中了不同的节点或规则；如需统一，请检查分流规则。"
                    : "仅开启系统代理时，不读取代理设置的程序会直连。建议启用 TUN 模式。", tab: .egress))
        }
        if let risk = egress.risk, risk.severity >= .warning {
            issues.append(Issue(
                id: "ip_risk", severity: .warning, title: "出口 IP 风险较高（\(risk.score)）",
                detail: risk.factors.joined(separator: "；"),
                advice: "部分网站可能要求验证码或拒绝服务，可更换为住宅或低共享节点。", tab: .egress))
        }
        if let zone = egress.primary.geo?.timezone, let remote = TimeZone(identifier: zone),
           remote.secondsFromGMT() != TimeZone.current.secondsFromGMT() {
            issues.append(Issue(
                id: "timezone", severity: .info, title: "时区与出口不一致",
                detail: "本机 \(TimeZone.current.identifier)，出口 \(zone)。",
                advice: "网页可读取本机时区并据此推断你在使用代理。介意时可在系统设置中调整时区。", tab: .egress))
        }
        return issues
    }

    private static func dnsIssues(_ dns: DNSReport?, egress: EgressReport, local: LocalDiagnostics) -> [Issue] {
        var issues: [Issue] = []
        switch dnsVerdict(dns, egress: egress) {
        case .leak(let reason):
            issues.append(Issue(
                id: ViolationKey.dnsECS, severity: .critical, title: "DNS / ECS 泄露", detail: reason,
                advice: "在代理客户端启用 DNS 劫持或 Fake-IP，并把上游改为境外 DoH。", tab: .dns))
        case .domesticInconclusive(let reason):
            issues.append(Issue(
                id: "dns_inconclusive", severity: .warning, title: "DNS 经过国内节点", detail: reason,
                advice: "如需彻底避免，请将代理客户端的默认上游 DNS 改为境外 DoH。", tab: .dns))
        case .unknown where dns != nil && !egress.allFailed:
            issues.append(Issue(
                id: "dns_unknown", severity: .info, title: "DNS 路径未能验证", detail: "权威 DNS 探针没有返回可用结果。",
                advice: "稍后重试，或在浏览器中打开在线检测。", tab: .dns))
        case .unknown, .overseas, .domesticExpected: break
        }
        if !local.domesticDNS.isEmpty, egress.system.geo?.isChina != true {
            let names = local.domesticDNS.map { "\($0.address)（\($0.domesticOperator ?? "")）" }.joined(separator: "、")
            let hijacked = dns?.fakeIPActive == true
            issues.append(Issue(
                id: "domestic_dns", severity: hijacked ? .info : .warning, title: "系统配置了国内 DNS", detail: names,
                advice: hijacked ? "当前由 TUN 劫持，暂无影响；代理退出后系统会直接向其查询。" : "建议改为 1.1.1.1 或 8.8.8.8，或启用 TUN 的 DNS 劫持。", tab: .dns))
        }
        return issues
    }

    private static func webRTCIssues(_ report: WebRTCReport?, egress: EgressReport, local: LocalDiagnostics) -> [Issue] {
        switch webRTCVerdict(report, egress: egress, physicalIPv6: local.physicalGlobalIPv6) {
        case .leak(let reason):
            return [Issue(
                id: ViolationKey.webRTC, severity: .critical, title: "WebRTC 真实地址泄露", detail: reason,
                advice: "启用 TUN 以接管 UDP，或在浏览器中限制 WebRTC 的非代理 UDP。", tab: .webRTC)]
        case .mismatch(let reason):
            return [Issue(
                id: "webrtc_mismatch", severity: .warning, title: "WebRTC 出口与网页不同", detail: reason,
                advice: "通常是 UDP 走了另一个节点；若该地址是你的真实 IP，请启用 TUN 接管 UDP。", tab: .webRTC)]
        case .unknown(let reason) where report != nil && !egress.allFailed:
            return [Issue(
                id: "webrtc_unknown", severity: .info, title: "WebRTC 未能验证", detail: reason,
                advice: "重新检测，或在浏览器中打开在线检测。", tab: .webRTC)]
        case .unknown, .noPublicAddress, .matchesEgress:
            return []
        }
    }

    private static func localIssues(_ local: LocalDiagnostics, egress: EgressReport) -> [Issue] {
        var issues: [Issue] = []
        let exposed = local.interfacesWithGlobalIPv6
        if !exposed.isEmpty, local.isProtected {
            let bypass = !local.ipv6Routes.bypassInterfaces.isEmpty
            issues.append(Issue(
                id: "physical_ipv6", severity: bypass ? .warning : .info, title: "物理网卡持有公网 IPv6",
                detail: exposed.map { "\($0.name)：\($0.globalIPv6.joined(separator: "、"))" }.joined(separator: "；"),
                advice: bypass ? "IPv6 路由未被隧道接管，支持 IPv6 的程序可能绕过代理。"
                    : "路由已被隧道接管；代理退出后会立即恢复直连。", tab: .local))
        }
        if !local.isProtected, !egress.guardedCountries.contains("CN") {
            issues.append(Issue(
                id: "unprotected", severity: .info, title: "未检测到代理或隧道",
                detail: "没有启用系统代理，也没有隧道接管路由。", advice: "如果你预期正在使用代理，请检查客户端状态。", tab: .local))
        }
        return issues
    }
}
