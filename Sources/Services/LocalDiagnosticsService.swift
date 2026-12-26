import Foundation
import Darwin
import SystemConfiguration

enum LocalDiagnosticsService {
    static func collect() async -> LocalDiagnostics {
        async let netstat = ShellRunner.run("/usr/sbin/netstat", ["-rn"], timeout: 5)
        async let dns = systemDNS()

        let routes = RouteTable.parse(netstat: await netstat.stdout)
        let (servers, source) = await dns
        return LocalDiagnostics(
            interfaces: interfaces(),
            ipv4Routes: RouteTable.capture(family: .v4, routes: routes),
            ipv6Routes: RouteTable.capture(family: .v6, routes: routes),
            proxy: systemProxy(),
            dnsServers: servers,
            dnsSource: source
        )
    }

    // MARK: - 网卡

    /// 当前处于 UP + RUNNING 且带有地址的物理网卡与隧道。
    static func interfaces() -> [NetInterface] {
        let labels = interfaceLabels()
        var found: [String: NetInterface] = [:]
        for (name, address) in activeAddresses() {
            let kind = InterfaceKind(name: name)
            guard kind != .other else { continue }
            var item = found[name] ?? NetInterface(
                name: name,
                displayName: labels[name]?.title ?? (kind == .tunnel ? "虚拟隧道" : "网络接口"),
                kind: kind,
                isWiFi: labels[name]?.isWiFi ?? false
            )
            if IPAddressTools.isIPv4(address) { item.ipv4.append(address) } else { item.ipv6.append(address) }
            found[name] = item
        }
        return found.values.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// 仍持有可路由地址的物理网卡；断网后用它核实内核里的真实链路状态。
    static func routablePhysicalInterfaces() -> [String] {
        let names = activeAddresses()
            .filter { InterfaceKind(name: $0.name) == .physical && IPAddressTools.isRoutableInterfaceAddress($0.address) }
            .map(\.name)
        return Array(Set(names)).sorted()
    }

    private static func activeAddresses() -> [(name: String, address: String)] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        var result: [(name: String, address: String)] = []
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            let flags = Int32(bitPattern: entry.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, let socketAddress = entry.ifa_addr else { continue }
            let length: Int
            switch Int32(socketAddress.pointee.sa_family) {
            case AF_INET: length = MemoryLayout<sockaddr_in>.size
            case AF_INET6: length = MemoryLayout<sockaddr_in6>.size
            default: continue
            }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(socketAddress, socklen_t(length), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
                  let address = IPAddr(host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }) else { continue }
            result.append((String(cString: entry.ifa_name), address.description))
        }
        return result
    }

    /// BSD 名称 → 系统本地化名称；Wi-Fi 由接口类型判定，与系统语言无关。
    private static func interfaceLabels() -> [String: (title: String, isWiFi: Bool)] {
        var labels: [String: (title: String, isWiFi: Bool)] = [:]
        for case let interface as SCNetworkInterface in SCNetworkInterfaceCopyAll() as NSArray {
            guard let bsd = SCNetworkInterfaceGetBSDName(interface) as String? else { continue }
            let title = SCNetworkInterfaceGetLocalizedDisplayName(interface) as String? ?? bsd
            let type = SCNetworkInterfaceGetInterfaceType(interface) as String?
            labels[bsd] = (title, type == kSCNetworkInterfaceTypeIEEE80211 as String)
        }
        return labels
    }

    // MARK: - 系统代理

    static func systemProxy() -> SystemProxyState {
        guard let raw = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return SystemProxyState()
        }
        func endpoint(_ enable: CFString, _ host: CFString, _ port: CFString, defaultPort: Int) -> SystemProxyState.Endpoint? {
            guard (raw[enable as String] as? Int) == 1,
                  let name = raw[host as String] as? String, !name.isEmpty else { return nil }
            return .init(host: name, port: raw[port as String] as? Int ?? defaultPort)
        }

        var state = SystemProxyState()
        state.http = endpoint(kCFNetworkProxiesHTTPEnable, kCFNetworkProxiesHTTPProxy, kCFNetworkProxiesHTTPPort, defaultPort: 80)
        state.https = endpoint(kCFNetworkProxiesHTTPSEnable, kCFNetworkProxiesHTTPSProxy, kCFNetworkProxiesHTTPSPort, defaultPort: 443)
        state.socks = endpoint(kCFNetworkProxiesSOCKSEnable, kCFNetworkProxiesSOCKSProxy, kCFNetworkProxiesSOCKSPort, defaultPort: 1080)
        if (raw[kCFNetworkProxiesProxyAutoConfigEnable as String] as? Int) == 1 {
            state.pacURL = raw[kCFNetworkProxiesProxyAutoConfigURLString as String] as? String
        }
        state.autoDiscovery = (raw[kCFNetworkProxiesProxyAutoDiscoveryEnable as String] as? Int) == 1
        state.exceptions = raw[kCFNetworkProxiesExceptionsList as String] as? [String] ?? []
        return state
    }

    // MARK: - 系统 DNS

    private static func systemDNS() async -> ([DNSServer], String) {
        let result = await ShellRunner.run("/usr/sbin/scutil", ["--dns"], timeout: 5)
        var entries = ScutilDNS.parse(result.stdout)
        var source = "scutil --dns"
        if entries.isEmpty, let text = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) {
            entries = ScutilDNS.parseResolvConf(text)
            source = "/etc/resolv.conf"
        }
        let servers = entries.map { entry in
            DNSServer(
                address: entry.address,
                domain: entry.domain,
                domesticOperator: IPAddr(entry.address).flatMap { domesticResolvers[$0] }
            )
        }
        return (servers, source)
    }

    private static let domesticResolvers: [IPAddr: String] = {
        let table: [String: [String]] = [
            "114DNS": ["114.114.114.114", "114.114.115.115", "114.114.114.119", "114.114.115.119", "114.114.114.110", "114.114.115.110"],
            "阿里 DNS": ["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"],
            "腾讯 DNSPod": ["119.29.29.29", "119.28.28.28", "182.254.116.116", "182.254.118.118", "2402:4e00::", "2402:4e00:1::"],
            "百度 DNS": ["180.76.76.76", "2400:da00::6666"],
            "字节火山 DNS": ["180.184.1.1", "180.184.2.2"],
            "CNNIC SDNS": ["1.2.4.8", "210.2.4.8", "2001:dc7:1000::1"],
            "360 DNS": ["101.226.4.6", "218.30.118.6", "123.125.81.6", "140.207.198.6"],
            "OneDNS": ["117.50.11.11", "52.80.66.66", "117.50.10.10", "52.80.52.52"],
            "清华 TUNA": ["101.6.6.6", "2001:da8::666"],
            "下一代互联网 IPv6 DNS": ["240c::6666", "240c::6644"],
        ]
        var map: [IPAddr: String] = [:]
        for (name, addresses) in table {
            for address in addresses.compactMap({ IPAddr($0) }) { map[address] = name }
        }
        return map
    }()
}
