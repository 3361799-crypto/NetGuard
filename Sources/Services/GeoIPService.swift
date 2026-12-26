import Foundation

/// 多数据源 GeoIP / ASN / 风险查询，带缓存与请求合并，避免周期轮询耗尽免费额度。
actor GeoIPService {
    static let shared = GeoIPService()

    enum Depth: Sendable {
        /// 并发查询全部数据源并投票，用于主出口。
        case consensus
        /// 依次回退，取第一个成功的结果，用于 DNS / WebRTC 地址。
        case quick
    }

    private struct CacheEntry {
        let info: GeoInfo
        let depth: Depth
        let expires: Date
    }

    private enum Provider: String, CaseIterable, Sendable {
        case ipAPI = "ip-api.com"
        case ipSB = "api.ip.sb"
        case ipWho = "ipwho.is"
        case ipapiIs = "api.ipapi.is"
    }

    private var cache: [String: CacheEntry] = [:]
    private var inFlight: [String: Task<GeoInfo?, Never>] = [:]

    func lookup(_ ip: String, depth: Depth, proxy: String? = nil) async -> GeoInfo? {
        guard IPAddressTools.isPublic(ip) else { return nil }
        if let hit = cache[ip], hit.expires > Date(), depth == .quick || hit.depth == .consensus { return hit.info }

        let key = "\(ip)|\(depth)"
        if let running = inFlight[key] { return await running.value }
        let task = Task { await Self.fetch(ip, depth: depth, proxy: proxy) }
        inFlight[key] = task
        let info = await task.value
        inFlight[key] = nil

        if let info {
            // 只有一个数据源应答时缩短有效期，便于稍后补全。
            let lifetime: TimeInterval = depth == .quick || info.providers.count >= 2 ? 3600 : 180
            cache[ip] = CacheEntry(info: info, depth: depth, expires: Date().addingTimeInterval(lifetime))
        }
        return info
    }

    private static func fetch(_ ip: String, depth: Depth, proxy: String?) async -> GeoInfo? {
        switch depth {
        case .quick:
            for provider in Provider.allCases {
                if let info = await query(provider, ip: ip, proxy: proxy) { return info }
            }
            return nil
        case .consensus:
            let results = await withTaskGroup(of: (Provider, GeoInfo?).self) { group in
                for provider in Provider.allCases {
                    group.addTask { (provider, await query(provider, ip: ip, proxy: proxy)) }
                }
                var collected: [Provider: GeoInfo] = [:]
                for await (provider, info) in group { collected[provider] = info }
                return collected
            }
            return merge(Provider.allCases.compactMap { results[$0] }, ip: ip)
        }
    }

    /// 国家按多数票决定；城市、ISP 等细节取自与多数一致的首个数据源，避免拼出自相矛盾的位置。
    private static func merge(_ infos: [GeoInfo], ip: String) -> GeoInfo? {
        guard !infos.isEmpty else { return nil }
        var votes: [String: Int] = [:]
        for code in infos.compactMap(\.countryCode) { votes[code, default: 0] += 1 }
        let top = votes.values.max() ?? 0
        let winner = infos.compactMap(\.countryCode).first { votes[$0] == top }
        let agreeing = infos.filter { $0.countryCode == winner }

        var merged = GeoInfo(ip: ip)
        merged.countryCode = winner
        merged.country = agreeing.firstValue(\.country)
        merged.region = agreeing.firstValue(\.region)
        merged.city = agreeing.firstValue(\.city)
        merged.timezone = agreeing.firstValue(\.timezone)
        merged.isp = infos.firstValue(\.isp)
        merged.asn = infos.firstValue(\.asn)
        merged.asName = infos.firstValue(\.asName)
        merged.abuserLevel = infos.firstValue(\.abuserLevel)
        merged.hostingVotes = infos.reduce(0) { $0 + $1.hostingVotes }
        merged.proxyVotes = infos.reduce(0) { $0 + $1.proxyVotes }
        merged.torVotes = infos.reduce(0) { $0 + $1.torVotes }
        merged.mobileVotes = infos.reduce(0) { $0 + $1.mobileVotes }
        merged.abuserVotes = infos.reduce(0) { $0 + $1.abuserVotes }
        merged.hasTypeFlags = infos.contains(where: \.hasTypeFlags)
        merged.providers = infos.flatMap(\.providers)
        merged.countryVotes = votes
        return merged
    }

    // MARK: - 各数据源

    private static func query(_ provider: Provider, ip: String, proxy: String?) async -> GeoInfo? {
        let host = ip.contains(":") ? ip.lowercased() : ip
        let url: String
        switch provider {
        case .ipAPI:
            // 免费接口只提供 HTTP。
            url = "http://ip-api.com/json/\(host)?lang=zh-CN&fields=status,country,countryCode,regionName,city,timezone,isp,as,asname,mobile,proxy,hosting"
        case .ipSB: url = "https://api.ip.sb/geoip/\(host)"
        case .ipWho: url = "https://ipwho.is/\(host)"
        case .ipapiIs: url = "https://api.ipapi.is/?q=\(host)"
        }
        var response = await CurlClient.get(url, timeout: 6)
        if response.json == nil, let proxy {
            response = await CurlClient.get(url, proxy: proxy, timeout: 6)
        }
        guard let json = response.json else { return nil }

        var info = GeoInfo(ip: ip)
        switch provider {
        case .ipAPI: parseIPAPI(json, into: &info)
        case .ipSB: parseIPSB(json, into: &info)
        case .ipWho: parseIPWho(json, into: &info)
        case .ipapiIs: parseIPAPIIs(json, into: &info)
        }
        guard let code = info.countryCode, code.count == 2 else { return nil }
        info.countryCode = code.uppercased()
        info.countryVotes = [code.uppercased(): 1]
        info.providers = [provider.rawValue]
        return info
    }

    private static func parseIPAPI(_ json: [String: Any], into info: inout GeoInfo) {
        guard json["status"] as? String == "success" else { return }
        info.countryCode = json["countryCode"] as? String
        info.country = json["country"] as? String
        info.region = json["regionName"] as? String
        info.city = json["city"] as? String
        info.timezone = json["timezone"] as? String
        info.isp = json["isp"] as? String
        info.asName = json["asname"] as? String
        if let asText = json["as"] as? String, let token = asText.split(separator: " ").first {
            info.asn = Int(token.dropFirst(2))
        }
        info.hasTypeFlags = json["hosting"] is Bool
        info.hostingVotes = json["hosting"] as? Bool == true ? 1 : 0
        info.proxyVotes = json["proxy"] as? Bool == true ? 1 : 0
        info.mobileVotes = json["mobile"] as? Bool == true ? 1 : 0
    }

    private static func parseIPSB(_ json: [String: Any], into info: inout GeoInfo) {
        info.countryCode = json["country_code"] as? String
        info.country = json["country"] as? String
        info.region = json["region"] as? String
        info.city = json["city"] as? String
        info.timezone = json["timezone"] as? String
        info.isp = json["isp"] as? String
        info.asn = json["asn"] as? Int
        info.asName = json["asn_organization"] as? String
    }

    private static func parseIPWho(_ json: [String: Any], into info: inout GeoInfo) {
        guard json["success"] as? Bool == true else { return }
        let connection = json["connection"] as? [String: Any]
        info.countryCode = json["country_code"] as? String
        info.country = json["country"] as? String
        info.region = json["region"] as? String
        info.city = json["city"] as? String
        info.timezone = (json["timezone"] as? [String: Any])?["id"] as? String
        info.isp = connection?["isp"] as? String
        info.asn = connection?["asn"] as? Int
        info.asName = connection?["org"] as? String
        if let type = connection?["type"] as? String {
            info.hasTypeFlags = true
            info.hostingVotes = type == "hosting" ? 1 : 0
        }
    }

    private static func parseIPAPIIs(_ json: [String: Any], into info: inout GeoInfo) {
        let location = json["location"] as? [String: Any]
        let network = json["asn"] as? [String: Any]
        let company = json["company"] as? [String: Any]
        info.countryCode = location?["country_code"] as? String
        info.country = location?["country"] as? String
        info.region = location?["state"] as? String
        info.city = location?["city"] as? String
        info.timezone = location?["timezone"] as? String
        info.isp = company?["name"] as? String ?? network?["org"] as? String
        info.asn = network?["asn"] as? Int
        info.asName = network?["org"] as? String
        info.hasTypeFlags = json["is_datacenter"] is Bool
        info.hostingVotes = json["is_datacenter"] as? Bool == true ? 1 : 0
        info.proxyVotes = json["is_vpn"] as? Bool == true || json["is_proxy"] as? Bool == true ? 1 : 0
        info.torVotes = json["is_tor"] as? Bool == true ? 1 : 0
        info.mobileVotes = json["is_mobile"] as? Bool == true ? 1 : 0
        info.abuserVotes = json["is_abuser"] as? Bool == true ? 1 : 0
        // 形如 "0.0039 (Low)"。
        if let raw = company?["abuser_score"] as? String, let open = raw.firstIndex(of: "("),
           let close = raw.lastIndex(of: ")"), open < close {
            info.abuserLevel = String(raw[raw.index(after: open)..<close])
        }
    }
}

private extension Array where Element == GeoInfo {
    func firstValue<T>(_ keyPath: KeyPath<GeoInfo, T?>) -> T? {
        for item in self {
            guard let value = item[keyPath: keyPath] else { continue }
            if let text = value as? String, text.isEmpty { continue }
            return value
        }
        return nil
    }
}
