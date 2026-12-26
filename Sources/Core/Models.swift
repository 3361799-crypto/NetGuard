import Foundation

enum Severity: Int, Codable, Comparable, Sendable {
    case ok, info, warning, critical
    static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rawValue < rhs.rawValue }
}

// MARK: - 本地网络

struct NetInterface: Identifiable, Equatable, Sendable {
    let name: String
    let displayName: String
    let kind: InterfaceKind
    let isWiFi: Bool
    var ipv4: [String] = []
    var ipv6: [String] = []

    var id: String { name }
    var globalIPv6: [String] { ipv6.filter(IPAddressTools.isGlobalUnicastIPv6) }
    var routableAddresses: [String] { (ipv4 + ipv6).filter(IPAddressTools.isRoutableInterfaceAddress) }
    /// 系统服务（接力、专用代理等）也会创建 utun，但只带链路本地地址；真正的代理/VPN 隧道会分配 IPv4 或非链路本地 IPv6。
    var isActiveTunnel: Bool {
        kind == .tunnel && (!ipv4.isEmpty || ipv6.contains { !$0.lowercased().hasPrefix("fe80") })
    }
}

struct SystemProxyState: Equatable, Sendable {
    struct Endpoint: Equatable, Sendable {
        let host: String
        let port: Int
        var text: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
    }

    var http: Endpoint?
    var https: Endpoint?
    var socks: Endpoint?
    var pacURL: String?
    var autoDiscovery = false
    var exceptions: [String] = []

    /// 自动发现（WPAD）只表示"允许查找"，不代表真的存在代理，因此不计入。
    var isEnabled: Bool { http != nil || https != nil || socks != nil || pacURL != nil }

    /// 传给 `curl -x` 的地址。仅配置 PAC / 自动发现时返回 nil：curl 无法执行 PAC 脚本。
    var curlProxy: String? {
        if let endpoint = https ?? http { return "http://\(endpoint.text)" }
        if let socks { return "socks5h://\(socks.text)" }
        return nil
    }

    var summary: String {
        var parts: [String] = []
        if let http { parts.append("HTTP \(http.text)") }
        if let https { parts.append("HTTPS \(https.text)") }
        if let socks { parts.append("SOCKS \(socks.text)") }
        if let pacURL { parts.append("PAC \(pacURL)") }
        if autoDiscovery { parts.append("自动发现") }
        return parts.isEmpty ? "未启用" : parts.joined(separator: " · ")
    }
}

struct DNSServer: Identifiable, Equatable, Sendable {
    let address: String
    let domain: String?
    /// 国内公共 DNS 的运营方；nil 表示不在已知列表中。
    let domesticOperator: String?
    var id: String { address + "|" + (domain ?? "") }
}

struct LocalDiagnostics: Equatable, Sendable {
    let interfaces: [NetInterface]
    let ipv4Routes: RouteCapture
    let ipv6Routes: RouteCapture
    let proxy: SystemProxyState
    let dnsServers: [DNSServer]
    let dnsSource: String

    var physical: [NetInterface] { interfaces.filter { $0.kind == .physical } }
    var tunnels: [NetInterface] { interfaces.filter(\.isActiveTunnel) }
    var physicalGlobalIPv6: [String] { physical.flatMap(\.globalIPv6) }
    var interfacesWithGlobalIPv6: [NetInterface] { physical.filter { !$0.globalIPv6.isEmpty } }
    var hasPhysicalLink: Bool { physical.contains { !$0.routableAddresses.isEmpty } }
    var domesticDNS: [DNSServer] { dnsServers.filter { $0.domesticOperator != nil } }
    var isProtected: Bool { ipv4Routes.usesTunnel || proxy.isEnabled }
}

// MARK: - GeoIP

enum NetworkType: String, Sendable {
    case residential = "RES"
    case datacenter = "DCH"
    case vpnProxy = "VPN/Proxy"
    case mobile = "MOB"
    case unknown = "未知"

    var explanation: String {
        switch self {
        case .residential: return "未见机房或代理标记，推测为住宅宽带"
        case .datacenter: return "数据中心 / 机房"
        case .vpnProxy: return "已被标记为 VPN 或代理"
        case .mobile: return "移动蜂窝网络"
        case .unknown: return "数据源未提供网络类型"
        }
    }
}

struct GeoInfo: Equatable, Sendable {
    let ip: String
    var countryCode: String?
    var country: String?
    var region: String?
    var city: String?
    var isp: String?
    var asn: Int?
    var asName: String?
    var timezone: String?
    var hostingVotes = 0
    var proxyVotes = 0
    var torVotes = 0
    var mobileVotes = 0
    var abuserVotes = 0
    var abuserLevel: String?
    /// 至少有一个数据源给出了机房/代理/移动网络标记。
    var hasTypeFlags = false
    var providers: [String] = []
    var countryVotes: [String: Int] = [:]

    var types: [NetworkType] {
        var result: [NetworkType] = []
        if proxyVotes + torVotes > 0 { result.append(.vpnProxy) }
        if hostingVotes > 0 || isKnownHostingNetwork { result.append(.datacenter) }
        if mobileVotes > 0 { result.append(.mobile) }
        if result.isEmpty { result.append(hasTypeFlags ? .residential : .unknown) }
        return result
    }

    var location: String {
        var parts: [String] = []
        for part in [country, region, city].compactMap({ $0 }) where !part.isEmpty && !parts.contains(part) {
            parts.append(part)
        }
        return parts.isEmpty ? "未知位置" : parts.joined(separator: " · ")
    }

    var asnText: String {
        [asn.map { "AS\($0)" }, asName].compactMap { $0 }.joined(separator: " ")
    }

    var isChina: Bool { countryCode == "CN" }

    /// 国家库误判时的第二判据：中国大陆运营商的 ASN 或名称。
    var isChineseCarrier: Bool {
        if let asn, Self.chineseCarrierASNs.contains(asn) { return true }
        let text = [isp, asName].compactMap { $0 }.joined(separator: " ").lowercased()
        return ["chinanet", "china telecom", "china unicom", "china mobile communications", "cernet", "中国电信", "中国联通", "中国移动"]
            .contains { text.contains($0) }
    }

    /// 数据库对新启用的机房网段常常漏标，因此再用运营方 ASN 与名称判断，避免把机房 IP 误报为住宅。
    var isKnownHostingNetwork: Bool {
        if let asn, Self.hostingASNs.contains(asn) { return true }
        let text = [isp, asName].compactMap { $0 }.joined(separator: " ").lowercased()
        return Self.hostingKeywords.contains { text.contains($0) }
    }

    private static let hostingKeywords = [
        "datacamp", "cdn77", "cdnext", "m247", "leaseweb", "digitalocean", "linode", "akamai", "vultr", "choopa", "constant company",
        "hetzner", "ovh", "contabo", "scaleway", "amazon", "google cloud", "microsoft", "oracle", "cloudflare", "fastly",
        "alibaba", "tencent", "huawei cloud", "zenlayer", "cogent", "gthost", "psychz", "colocrossing", "hostinger", "racknerd", "dmit",
        "hosting", "datacenter", "data center", "colocation", "dedicated server", "vps", "cloud",
    ]
    private static let hostingASNs: Set<Int> = [
        212238, 60068, 9009, 14061, 63949, 20473, 24940, 213230, 16276, 51167, 12876, 60781, 28753, 16509, 14618, 396982,
        8075, 31898, 13335, 54113, 45102, 132203, 136907, 21859, 25820, 906, 36352, 35916, 40676, 47583,
    ]

    private static let chineseCarrierASNs: Set<Int> = [
        4134, 4812, 4847, 23724, 23764,                                          // 电信
        4837, 4808, 9929, 17621, 17622, 17623,                                   // 联通
        9808, 24400, 24444, 24445, 56040, 56041, 56042, 56044, 56046, 56047, 56048, // 移动
        4538, 23910,                                                             // 教育网
    ]
}

struct RiskAssessment: Equatable, Sendable {
    let score: Int
    let factors: [String]

    var level: String {
        switch score {
        case ..<25: return "低"
        case ..<55: return "中"
        default: return "高"
        }
    }
    var severity: Severity {
        switch score {
        case ..<25: return .ok
        case ..<55: return .info
        default: return .warning
        }
    }
}

// MARK: - 出口

struct SourceResult: Identifiable, Equatable, Sendable {
    let name: String
    let ip: String?
    let error: String?
    let latencyMs: Int?
    var id: String { name }
}

struct PathEgress: Equatable, Sendable {
    let ip: String?
    let sources: [SourceResult]
    var geo: GeoInfo?

    /// 不同数据源看到了不同出口：通常是负载均衡或按域名分流。
    var distinctIPs: [String] { Array(Set(sources.compactMap(\.ip))).sorted() }
}

enum IPv6Status: Equatable, Sendable {
    case unavailable
    case proxied
    case directLeak(String)

    var label: String {
        switch self {
        case .unavailable: return "已阻断 / 不可用"
        case .proxied: return "经代理转发"
        case .directLeak: return "直连泄露"
        }
    }
}

enum RateLimitProbe: Equatable, Sendable {
    case normal, limited, unknown
}

struct EgressReport: Equatable, Sendable {
    /// 操作系统路由路径（TUN 或直连），即终端程序看到的出口。
    var system: PathEgress
    /// 系统代理路径，即浏览器看到的出口；未启用系统代理时为 nil。
    var proxy: PathEgress?
    var ipv6: PathEgress
    var ipv6Status: IPv6Status
    /// 国内站点看到的出口。规则分流时通常是真实 IP，属正常现象，仅用于对照。
    var domesticView: String?
    var ipinfo: RateLimitProbe
    var risk: RiskAssessment?
    let proxyConfigured: Bool
    let tunnelActive: Bool

    /// 对外展示的主出口。仅开启系统代理时，浏览器流量走代理路径，应以它为准。
    var primary: PathEgress {
        if !tunnelActive, let proxy, proxy.ip != nil { return proxy }
        return system.ip != nil ? system : (proxy ?? system)
    }

    /// 应当被代理保护的路径。只开系统代理时，终端直连本就不受保护，不能据此判定"回落直连"。
    var guardedPaths: [PathEgress] {
        guard let proxy else {
            // 只配置了 PAC：curl 无法复现浏览器路径，宁可视为未知，也不拿终端直连去误判。
            return proxyConfigured && !tunnelActive ? [] : [system]
        }
        return tunnelActive ? [system, proxy] : [proxy]
    }

    var guardedCountries: [String] { guardedPaths.compactMap { $0.geo?.countryCode } }

    var pathsDisagree: Bool {
        guard let a = system.ip, let b = proxy?.ip else { return false }
        return a != b
    }

    var allFailed: Bool { system.ip == nil && proxy?.ip == nil && ipv6.ip == nil }
}

// MARK: - DNS

struct DNSNode: Identifiable, Equatable, Sendable {
    enum Role: String, Sendable { case resolver = "递归解析器 (NS)", ecs = "客户端子网 (ECS)" }
    let role: Role
    let value: String
    let geo: GeoInfo?
    var id: String { role.rawValue + value }
}

struct DNSReport: Equatable, Sendable {
    enum FakeIP: Equatable, Sendable { case active(String), inactive, unknown }
    let fakeIP: FakeIP
    let nodes: [DNSNode]
    let probesAnswered: Int

    var fakeIPActive: Bool { if case .active = fakeIP { return true } else { return false } }
    var domesticNodes: [DNSNode] { nodes.filter { $0.geo?.isChina == true } }
}

enum DNSVerdict: Equatable, Sendable {
    case unknown
    case overseas
    /// 出口本身就在国内，国内解析是预期行为。
    case domesticExpected
    /// 国内解析但证据不充分（Fake-IP 模式下，TXT 查询路径不代表真实浏览流量）。
    case domesticInconclusive(String)
    case leak(String)
}

// MARK: - WebRTC

struct WebRTCReport: Equatable, Sendable {
    enum Completion: Equatable, Sendable { case complete, timedOut, unsupported, failed(String) }
    let completion: Completion
    let candidates: [ICECandidate]
    var geo: [String: GeoInfo] = [:]

    var publicAddresses: [String] {
        var seen: [String] = []
        for candidate in candidates where candidate.isPublic && !seen.contains(candidate.address) {
            seen.append(candidate.address)
        }
        return seen
    }
    var isConclusive: Bool {
        switch completion {
        case .complete: return true
        case .timedOut: return !candidates.isEmpty
        case .unsupported, .failed: return false
        }
    }
}

enum WebRTCVerdict: Equatable, Sendable {
    case unknown(String)
    /// STUN 没有返回公网地址。
    case noPublicAddress
    case matchesEgress
    /// 与 HTTP 出口不同，但没有证据表明是真实地址（多为 UDP 走了另一个节点）。
    case mismatch(String)
    case leak(String)
}

// MARK: - 连通性

struct EndpointResult: Identifiable, Equatable, Sendable {
    let name: String
    let host: String
    let status: Int?
    let ttfbMs: Int?
    let note: String
    let severity: Severity
    var id: String { name }
}

struct ConnectivityReport: Equatable, Sendable {
    let endpoints: [EndpointResult]
    let colo: String?
    let viaProxy: Bool
}

// MARK: - 汇总

struct DiagnosticsSnapshot: Equatable, Sendable {
    var local: LocalDiagnostics?
    var egress: EgressReport?
    var dns: DNSReport?
    var webRTC: WebRTCReport?
    var connectivity: ConnectivityReport?
    var completedAt: Date?
}

struct HistoryEvent: Identifiable, Codable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    let severity: Severity
    let title: String
    let detail: String
}
