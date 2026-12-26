import Foundation

/// 权威 DNS 探针（TXT）的解析结果。
struct DNSProbeAnswer: Equatable, Sendable {
    /// 向权威服务器发起查询的递归解析器地址。
    var resolvers: [String] = []
    /// EDNS Client Subnet，形如 `1.2.3.0/24`。
    var clientSubnets: [String] = []

    /// 同时支持两种应答：
    /// - `whoami.ds.akahelp.net`：`"ns" "1.2.3.4"`、`"ecs" "1.2.3.0/24/24"`、`"ip" "…"`
    /// - `o-o.myaddr.l.google.com`：`"1.2.3.4"`、`"edns0-client-subnet 1.2.3.0/24"`
    static func parse(_ digShortTXT: String) -> DNSProbeAnswer {
        var answer = DNSProbeAnswer()
        for line in digShortTXT.split(whereSeparator: \.isNewline) where !line.hasPrefix(";") {
            let words = line.split(whereSeparator: { $0 == "\"" || $0 == " " }).map(String.init)
            guard let first = words.first else { continue }
            let value = words.dropFirst().first
            switch first.lowercased() {
            case "ns":
                if let value, IPAddressTools.isPublic(value) { answer.addResolver(value) }
            case "ecs", "edns0-client-subnet":
                if let value, let subnet = normalizeSubnet(value) { answer.addSubnet(subnet) }
            case "ip":
                break
            default:
                if words.count == 1, IPAddressTools.isPublic(first) { answer.addResolver(first) }
            }
        }
        return answer
    }

    mutating func merge(_ other: DNSProbeAnswer) {
        other.resolvers.forEach { addResolver($0) }
        other.clientSubnets.forEach { addSubnet($0) }
    }

    private mutating func addResolver(_ ip: String) {
        if !resolvers.contains(ip) { resolvers.append(ip) }
    }

    private mutating func addSubnet(_ subnet: String) {
        if !clientSubnets.contains(subnet) { clientSubnets.append(subnet) }
    }

    /// `1.2.3.0/24/24`（地址/源前缀/作用域前缀）→ `1.2.3.0/24`；`/0` 表示解析器主动隐藏了子网，忽略。
    private static func normalizeSubnet(_ raw: String) -> String? {
        let parts = raw.split(separator: "/").map(String.init)
        guard parts.count >= 2, let block = CIDR("\(parts[0])/\(parts[1])"), block.prefix > 0,
              IPAddressTools.isPublic(parts[0]) else { return nil }
        return "\(block.network)/\(block.prefix)"
    }
}

struct ICECandidate: Hashable, Sendable {
    enum Kind: String, Sendable { case host, srflx, prflx, relay }

    let kind: Kind
    let transport: String
    let address: String

    var isMDNS: Bool { address.lowercased().hasSuffix(".local") }
    var isIPv6: Bool { IPAddressTools.isIPv6(address) }
    var isPublic: Bool { IPAddressTools.isPublic(address) }

    /// `candidate:<foundation> <component> <transport> <priority> <address> <port> typ <type> …`
    init?(sdp: String) {
        var line = sdp.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.hasPrefix("a=") { line = String(line.dropFirst(2)) }
        guard line.hasPrefix("candidate:") else { return nil }
        let fields = line.split(separator: " ").map(String.init)
        guard fields.count >= 8, let marker = fields.firstIndex(of: "typ"), marker + 1 < fields.count,
              let kind = Kind(rawValue: fields[marker + 1]) else { return nil }
        self.kind = kind
        transport = fields[2].lowercased()
        address = fields[4]
    }
}

/// `key=value` 行格式（Cloudflare `/cdn-cgi/trace`）。
enum CloudflareTrace {
    static func parse(_ body: String) -> [String: String] {
        var values: [String: String] = [:]
        for line in body.split(whereSeparator: \.isNewline) {
            let pair = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            if pair.count == 2 { values[String(pair[0])] = String(pair[1]) }
        }
        return values
    }
}

enum ScutilDNS {
    struct Entry: Equatable, Sendable {
        let address: String
        /// 仅对该域名生效的补充解析器；nil 表示全局解析器。
        let domain: String?
    }

    /// 解析 `scutil --dns` 的全局部分；scoped 段落会重复相同内容，跳过。
    static func parse(_ output: String) -> [Entry] {
        var entries: [Entry] = []
        var servers: [String] = []
        var domain: String?

        func flush() {
            for address in servers {
                let entry = Entry(address: address, domain: domain)
                if !entries.contains(entry) { entries.append(entry) }
            }
            servers = []
            domain = nil
        }

        for raw in output.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("DNS configuration (for scoped") { break }
            if line.hasPrefix("resolver #") { flush(); continue }
            guard let colon = line.range(of: " : ") else { continue }
            let key = line[..<colon.lowerBound].trimmingCharacters(in: .whitespaces)
            let value = line[colon.upperBound...].trimmingCharacters(in: .whitespaces)
            if key.hasPrefix("nameserver["), IPAddressTools.isValid(value) { servers.append(value) }
            if key == "domain" { domain = value }
        }
        flush()
        return entries
    }

    static func parseResolvConf(_ text: String) -> [Entry] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard words.count >= 2, words[0] == "nameserver", IPAddressTools.isValid(words[1]) else { return nil }
            return Entry(address: words[1], domain: nil)
        }
    }
}
