import Foundation

actor IPEgressService {
    static let shared = IPEgressService()

    private struct Source: Sendable {
        let name: String
        let url: String
    }

    private static let v4Sources = [
        Source(name: "ipify", url: "https://api.ipify.org"),
        Source(name: "icanhazip", url: "https://ipv4.icanhazip.com"),
        Source(name: "ip.sb", url: "https://api-ipv4.ip.sb/ip"),
        Source(name: "Cloudflare", url: "https://1.1.1.1/cdn-cgi/trace"),
    ]

    /// 第一个探针直接访问 IPv6 字面地址：即使代理客户端过滤了 AAAA 记录，也能发现仍可直出的 IPv6。
    private static let v6Sources = [
        Source(name: "Cloudflare (字面地址)", url: "https://[2606:4700:4700::1111]/cdn-cgi/trace"),
        Source(name: "ipify", url: "https://api6.ipify.org"),
        Source(name: "icanhazip", url: "https://ipv6.icanhazip.com"),
        Source(name: "ip.sb", url: "https://api-ipv6.ip.sb/ip"),
    ]

    private var rateLimitCache: (ip: String, result: RateLimitProbe, expires: Date)?

    func probe(local: LocalDiagnostics) async -> EgressReport {
        let proxyURL = local.proxy.curlProxy

        async let systemPath = Self.probePath(Self.v4Sources, family: .v4, proxy: nil)
        async let proxyPath = Self.probeProxy(proxyURL)
        async let v6Path = Self.probePath(Self.v6Sources, family: .v6, proxy: nil)
        async let domestic = CurlClient.get("https://myip.ipip.net")

        var system = await systemPath
        var proxied = await proxyPath
        var v6 = await v6Path
        let domesticView = IPAddressTools.firstPublicIP(in: await domestic.body, family: .v4)

        let (systemIP, proxyIP, v6IP) = (system.ip, proxied?.ip, v6.ip)
        async let systemGeo = Self.geo(systemIP, proxy: proxyURL)
        async let proxyGeo = Self.geo(proxyIP, proxy: proxyURL)
        async let v6Geo = Self.geo(v6IP, proxy: proxyURL)
        system.geo = await systemGeo
        proxied?.geo = await proxyGeo
        v6.geo = await v6Geo

        var report = EgressReport(
            system: system,
            proxy: proxied,
            ipv6: v6,
            ipv6Status: .unavailable,
            domesticView: domesticView,
            ipinfo: .unknown,
            risk: nil,
            proxyConfigured: local.proxy.isEnabled,
            tunnelActive: local.ipv4Routes.usesTunnel
        )
        report.ipv6Status = Self.classifyIPv6(
            v6, physical: local.physicalGlobalIPv6, guardedCountries: report.guardedCountries
        )
        if let ip = report.primary.ip {
            let usesProxy = report.primary.ip != system.ip
            report.ipinfo = await rateLimit(for: ip, proxy: usesProxy ? proxyURL : nil)
        }
        report.risk = report.primary.geo.map { Self.assessRisk($0, ipinfo: report.ipinfo) }
        return report
    }

    // MARK: - 出口探测

    private static func probeProxy(_ proxy: String?) async -> PathEgress? {
        guard let proxy else { return nil }
        return await probePath(v4Sources, family: .v4, proxy: proxy)
    }

    private static func probePath(_ sources: [Source], family: CurlClient.Family, proxy: String?) async -> PathEgress {
        let results = await withTaskGroup(of: (Int, SourceResult).self) { group in
            for (index, source) in sources.enumerated() {
                group.addTask { (index, await probeSource(source, family: family, proxy: proxy)) }
            }
            var collected: [(Int, SourceResult)] = []
            for await item in group { collected.append(item) }
            return collected.sorted { $0.0 < $1.0 }.map(\.1)
        }
        // 多数票；平票时取列表中靠前的数据源。
        var votes: [String: Int] = [:]
        for ip in results.compactMap(\.ip) { votes[ip, default: 0] += 1 }
        let top = votes.values.max() ?? 0
        let winner = results.compactMap(\.ip).first { votes[$0] == top }
        return PathEgress(ip: winner, sources: results)
    }

    private static func probeSource(_ source: Source, family: CurlClient.Family, proxy: String?) async -> SourceResult {
        let response = await CurlClient.get(source.url, family: family, proxy: proxy)
        let text = source.url.hasSuffix("/trace") ? CloudflareTrace.parse(response.body)["ip"] ?? "" : response.body
        let ip = response.ok ? IPAddressTools.firstPublicIP(in: text, family: family == .v4 ? .v4 : .v6) : nil
        let error = ip == nil ? response.error ?? "HTTP \(response.status)" : nil
        return SourceResult(name: source.name, ip: ip, error: error, latencyMs: ip == nil ? nil : response.ttfbMs)
    }

    private static func geo(_ ip: String?, proxy: String?) async -> GeoInfo? {
        guard let ip else { return nil }
        return await GeoIPService.shared.lookup(ip, depth: .consensus, proxy: proxy)
    }

    // MARK: - 判定

    static func classifyIPv6(_ path: PathEgress, physical: [String], guardedCountries: [String]) -> IPv6Status {
        let observed = path.distinctIPs
        guard !observed.isEmpty else { return .unavailable }
        // 逐个检查所有数据源看到的地址：只要有一个直出就是泄露，不能被多数票掩盖。
        if let direct = observed.first(where: { IPAddressTools.isDirectIPv6(egress: $0, physical: physical) }) {
            return .directLeak("出口 \(direct) 与物理网卡处于同一 /64 前缀")
        }
        let egressIsOverseas = !guardedCountries.isEmpty && !guardedCountries.contains("CN")
        if egressIsOverseas, let geo = path.geo {
            if geo.isChina { return .directLeak("IPv4 出口在境外，但 IPv6 出口归属中国大陆") }
            if geo.isChineseCarrier { return .directLeak("IPv6 出口属于中国大陆运营商 \(geo.asnText)") }
        }
        return .proxied
    }

    /// ipinfo.io 按来源 IP 限流：全新会话直接收到 429，说明有大量用户共用该出口。
    private func rateLimit(for ip: String, proxy: String?) async -> RateLimitProbe {
        if let cached = rateLimitCache, cached.ip == ip, cached.expires > Date() { return cached.result }
        let response = await CurlClient.get("https://ipinfo.io/json", proxy: proxy, discardBody: true)
        let result: RateLimitProbe
        switch response.status {
        case 429: result = .limited
        case 200..<300: result = .normal
        default: return .unknown
        }
        // 缓存 30 分钟，确保不会是本应用自己的轮询触发了限流。
        rateLimitCache = (ip, result, Date().addingTimeInterval(1800))
        return result
    }

    static func assessRisk(_ geo: GeoInfo, ipinfo: RateLimitProbe) -> RiskAssessment {
        var score = 0
        var factors: [String] = []
        func add(_ points: Int, _ reason: String) {
            score += points
            factors.append("\(reason)（+\(points)）")
        }
        if geo.torVotes > 0 { add(60, "被标记为 Tor 出口") }
        if geo.proxyVotes > 0 { add(geo.proxyVotes > 1 ? 40 : 30, "\(geo.proxyVotes) 个数据源标记为 VPN / 代理") }
        if geo.hostingVotes > 0 {
            add(25, "机房 / 数据中心网段")
        } else if geo.isKnownHostingNetwork {
            add(25, "运营方为机房服务商：\(geo.isp ?? geo.asnText)")
        }
        if geo.abuserVotes > 0 { add(25, "存在滥用记录") }
        if let level = geo.abuserLevel, ["High", "Very High", "Elevated"].contains(level) { add(15, "所属网段滥用评分：\(level)") }
        if ipinfo == .limited { add(15, "ipinfo.io 返回 429，出口被大量用户共享") }
        if geo.countryVotes.count > 1 {
            let detail = geo.countryVotes.sorted { $0.key < $1.key }.map { "\($0.key)×\($0.value)" }.joined(separator: " / ")
            add(10, "各数据库归属地不一致：\(detail)")
        }
        if factors.isEmpty { factors.append("未发现风险标记") }
        return RiskAssessment(score: min(score, 100), factors: factors)
    }
}
