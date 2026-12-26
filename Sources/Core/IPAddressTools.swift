import Foundation
import Darwin

/// 由 `inet_pton` 解析得到的精确字节表示。
struct IPAddr: Hashable, Sendable, CustomStringConvertible {
    enum Family: Sendable { case v4, v6 }

    let family: Family
    let bytes: [UInt8]

    init?(_ text: String) {
        var literal = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if literal.hasPrefix("["), literal.hasSuffix("]") {
            literal = String(literal.dropFirst().dropLast())
        }
        var hasZone = false
        if let percent = literal.firstIndex(of: "%") {
            literal = String(literal[..<percent])
            hasZone = true
        }

        var v4 = in_addr()
        if !hasZone, inet_pton(AF_INET, literal, &v4) == 1 {
            family = .v4
            bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, literal, &v6) == 1 {
            family = .v6
            bytes = withUnsafeBytes(of: &v6) { Array($0) }
            return
        }
        return nil
    }

    init?(family: Family, bytes: [UInt8]) {
        guard bytes.count == (family == .v4 ? 4 : 16) else { return nil }
        self.family = family
        self.bytes = bytes
    }

    /// 规范化文本形式（`inet_ntop`）。
    var description: String {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let af = family == .v4 ? AF_INET : AF_INET6
        let ok = bytes.withUnsafeBytes { inet_ntop(af, $0.baseAddress, &buffer, socklen_t(buffer.count)) != nil }
        guard ok else { return "" }
        return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    /// `::ffff:a.b.c.d` 形式还原成 IPv4，其余原样返回。
    var unmapped: IPAddr {
        guard family == .v6, bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff,
              let v4 = IPAddr(family: .v4, bytes: Array(bytes[12..<16])) else { return self }
        return v4
    }
}

struct CIDR: Hashable, Sendable {
    let network: IPAddr
    let prefix: Int

    init?(network: IPAddr, prefix: Int) {
        guard prefix >= 0, prefix <= network.bytes.count * 8 else { return nil }
        self.network = network
        self.prefix = prefix
    }

    /// 接受 `a.b.c.d/n`、`x::/n`，或裸地址（等价于主机路由）。
    init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let first = parts.first, let address = IPAddr(String(first)) else { return nil }
        guard parts.count == 2 else {
            self.init(network: address, prefix: address.bytes.count * 8)
            return
        }
        let digits = parts[1]
        guard !digits.isEmpty, digits.utf8.allSatisfy({ (48...57).contains($0) }), let prefix = Int(digits) else {
            return nil
        }
        self.init(network: address, prefix: prefix)
    }

    func contains(_ ip: IPAddr) -> Bool {
        guard ip.family == network.family else { return false }
        let whole = prefix / 8
        guard ip.bytes[0..<whole] == network.bytes[0..<whole] else { return false }
        let rest = prefix % 8
        guard rest > 0 else { return true }
        let mask = UInt8(truncatingIfNeeded: 0xff << (8 - rest))
        return ip.bytes[whole] & mask == network.bytes[whole] & mask
    }
}

enum IPAddressTools {
    static let fakeIPRange = CIDR("198.18.0.0/15")!
    static let globalUnicastV6 = CIDR("2000::/3")!
    private static let documentationV6 = CIDR("2001:db8::/32")!

    /// 不会出现在公网上的 IPv4 段。
    private static let nonPublicV4: [CIDR] = [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    ].compactMap { CIDR($0) }

    private static let unroutableV4: [CIDR] = [
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    ].compactMap { CIDR($0) }

    static func contains(cidr: String, ip: String) -> Bool {
        guard let block = CIDR(cidr), let address = IPAddr(ip) else { return false }
        return block.contains(address)
    }

    static func isValid(_ text: String) -> Bool { IPAddr(text) != nil }
    static func isIPv4(_ text: String) -> Bool { IPAddr(text)?.family == .v4 }
    static func isIPv6(_ text: String) -> Bool { IPAddr(text)?.family == .v6 }

    static func isFakeIP(_ text: String) -> Bool {
        guard let ip = IPAddr(text) else { return false }
        return fakeIPRange.contains(ip)
    }

    static func isPublicIPv4(_ text: String) -> Bool {
        guard let ip = IPAddr(text)?.unmapped, ip.family == .v4 else { return false }
        return !nonPublicV4.contains { $0.contains(ip) }
    }

    static func isGlobalUnicastIPv6(_ text: String) -> Bool {
        guard let ip = IPAddr(text), ip.family == .v6 else { return false }
        return globalUnicastV6.contains(ip) && !documentationV6.contains(ip)
    }

    static func isPublic(_ text: String) -> Bool { isPublicIPv4(text) || isGlobalUnicastIPv6(text) }

    /// 能够经由网关访问外网的接口地址：RFC1918 / CGNAT 也算，链路本地与环回不算。
    static func isRoutableInterfaceAddress(_ text: String) -> Bool {
        guard let ip = IPAddr(text) else { return false }
        switch ip.family {
        case .v4: return !unroutableV4.contains { $0.contains(ip) }
        case .v6: return isGlobalUnicastIPv6(text)
        }
    }

    /// 出口 IPv6 是否与任一物理网卡的公网 IPv6 位于同一 /64，即流量没有经过隧道。
    ///
    /// 只比较前 64 位：隐私扩展会让接口标识不断变化，但运营商下发的前缀不变。
    static func isDirectIPv6(egress: String, physical: [String]) -> Bool {
        guard isGlobalUnicastIPv6(egress), let target = IPAddr(egress),
              let block = CIDR(network: target, prefix: 64) else { return false }
        return physical.contains { candidate in
            guard isGlobalUnicastIPv6(candidate), let ip = IPAddr(candidate) else { return false }
            return block.contains(ip)
        }
    }

    /// 从任意文本中取出第一个公网 IP。
    static func firstPublicIP(in text: String, family: IPAddr.Family) -> String? {
        let allowed = CharacterSet(charactersIn: "0123456789abcdefABCDEF:.")
        for token in text.components(separatedBy: allowed.inverted) where !token.isEmpty {
            let trimmed = token.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if let ip = IPAddr(trimmed), ip.family == family, isPublic(trimmed) { return ip.description }
        }
        return nil
    }
}
