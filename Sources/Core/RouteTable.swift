import Foundation

enum InterfaceKind: Sendable {
    case physical, tunnel, other

    init(name: String) {
        let suffixIsNumber: (String) -> Bool = { prefix in
            name.hasPrefix(prefix) && name.count > prefix.count && name.dropFirst(prefix.count).allSatisfy(\.isNumber)
        }
        if name == "bridge0" || suffixIsNumber("en") {
            self = .physical
        } else if ["utun", "wg", "tun", "tap", "ppp", "ipsec"].contains(where: suffixIsNumber) {
            self = .tunnel
        } else {
            self = .other
        }
    }
}

struct RouteEntry: Sendable, Equatable {
    let destination: CIDR
    let gateway: String
    let flags: String
    let interface: String

    /// `I` = RTF_IFSCOPE：只对显式绑定该接口的套接字生效，普通流量不会命中。
    /// macOS 会为每个系统 utun 安装一条 scoped 的 IPv6 默认路由，不能算作"已被 TUN 接管"。
    var isScoped: Bool { flags.contains("I") }
    /// `R` / `B` = 拒绝 / 黑洞路由。
    var isBlocked: Bool { flags.contains("R") || flags.contains("B") }
}

enum RouteCapture: Sendable, Equatable {
    /// 所有采样目的地都进入隧道。
    case captured([String])
    /// 部分目的地走隧道、部分走物理网卡（分流）。
    case partial(tunnel: [String], physical: [String])
    /// 全部从物理网卡直出。
    case bypass([String])
    /// 没有可用路由。
    case none

    var isCaptured: Bool { if case .captured = self { return true } else { return false } }
    var usesTunnel: Bool {
        switch self {
        case .captured, .partial: return true
        case .bypass, .none: return false
        }
    }
    var bypassInterfaces: [String] {
        switch self {
        case .partial(_, let physical), .bypass(let physical): return physical
        case .captured, .none: return []
        }
    }
}

enum RouteTable {
    static func parse(netstat output: String) -> [RouteEntry] {
        var entries: [RouteEntry] = []
        var family: IPAddr.Family?
        var interfaceColumn = 3

        for line in output.split(whereSeparator: \.isNewline) {
            let columns = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard let head = columns.first else { continue }
            if head == "Internet:" { family = .v4; continue }
            if head == "Internet6:" { family = .v6; continue }
            if head == "Destination" {
                interfaceColumn = columns.firstIndex(of: "Netif") ?? 3
                continue
            }
            guard let family, columns.count > interfaceColumn,
                  let destination = parseDestination(head, family: family) else { continue }
            entries.append(RouteEntry(
                destination: destination,
                gateway: columns[1],
                flags: columns[2],
                interface: columns[interfaceColumn]
            ))
        }
        return entries
    }

    /// 还原 netstat 的缩写：`default`、`1`(=1.0.0.0/8)、`2/7`、`128.0/1`、`169.254`(=/16)、`fe80::%en0/64`。
    static func parseDestination(_ text: String, family: IPAddr.Family) -> CIDR? {
        if text == "default" {
            return CIDR(family == .v4 ? "0.0.0.0/0" : "::/0")
        }
        let parts = text.split(separator: "/", maxSplits: 1).map(String.init)
        guard let address = parts.first else { return nil }

        switch family {
        case .v6:
            let bare = address.split(separator: "%").first.map(String.init) ?? address
            return CIDR(parts.count == 2 ? "\(bare)/\(parts[1])" : bare)
        case .v4:
            let octets = address.split(separator: ".").map(String.init)
            guard (1...4).contains(octets.count) else { return nil }
            let padded = (octets + Array(repeating: "0", count: 4 - octets.count)).joined(separator: ".")
            return CIDR("\(padded)/\(parts.count == 2 ? parts[1] : String(octets.count * 8))")
        }
    }

    /// 普通（未绑定接口）流量的最长前缀匹配。
    static func lookup(_ ip: IPAddr, in routes: [RouteEntry]) -> RouteEntry? {
        var best: RouteEntry?
        for route in routes where !route.isScoped && route.destination.contains(ip) {
            if best == nil || route.destination.prefix > best!.destination.prefix { best = route }
        }
        return best
    }

    /// 对整个公网空间采样并逐个查路由，而不是只看默认路由：
    /// 代理客户端常用 `1/8、2/7、4/6…` 这类更具体的路由覆盖物理默认路由。
    static func capture(family: IPAddr.Family, routes: [RouteEntry]) -> RouteCapture {
        var tunnel = Set<String>()
        var physical = Set<String>()
        for sample in family == .v4 ? samplesV4 : samplesV6 {
            guard let route = lookup(sample, in: routes), !route.isBlocked else { continue }
            switch InterfaceKind(name: route.interface) {
            case .tunnel: tunnel.insert(route.interface)
            case .physical: physical.insert(route.interface)
            case .other: break
            }
        }
        switch (tunnel.isEmpty, physical.isEmpty) {
        case (true, true): return .none
        case (false, true): return .captured(tunnel.sorted())
        case (true, false): return .bypass(physical.sorted())
        case (false, false): return .partial(tunnel: tunnel.sorted(), physical: physical.sorted())
        }
    }

    /// 每个公网 /8 取一个地址；第二段选 200 以避开 100.64/10、169.254/16、172.16/12、192.168/16、198.18/15。
    private static let samplesV4: [IPAddr] = (1...223)
        .filter { $0 != 10 && $0 != 127 }
        .compactMap { IPAddr("\($0).200.77.88") }

    /// 覆盖各地区注册机构的 2000::/3 地址。
    private static let samplesV6: [IPAddr] = [
        "2001:4860:4860::8888", "2400:3200::1", "2606:4700:4700::1111", "2620:fe::fe",
        "2804:14c::1", "2a00:1450:4001::1", "2c0f:fb50::1", "3fff:ffff::1",
    ].compactMap { IPAddr($0) }
}
