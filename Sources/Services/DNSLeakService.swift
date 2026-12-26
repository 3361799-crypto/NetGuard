import Foundation

enum DNSLeakService {
    static func probe(proxy: String?) async -> DNSReport {
        async let fakeIP = detectFakeIP()
        async let akamai = queryTXT("whoami.ds.akahelp.net")
        async let google = queryTXT("o-o.myaddr.l.google.com")

        let answers = [await akamai, await google]
        var merged = DNSProbeAnswer()
        answers.forEach { merged.merge($0) }

        let targets = merged.resolvers.map { (DNSNode.Role.resolver, $0) }
            + merged.clientSubnets.map { (DNSNode.Role.ecs, $0) }
        let nodes = await withTaskGroup(of: (Int, DNSNode).self) { group in
            for (index, target) in targets.enumerated() {
                group.addTask {
                    let ip = target.1.split(separator: "/").first.map(String.init) ?? target.1
                    let geo = await GeoIPService.shared.lookup(ip, depth: .quick, proxy: proxy)
                    return (index, DNSNode(role: target.0, value: target.1, geo: geo))
                }
            }
            var collected: [(Int, DNSNode)] = []
            for await item in group { collected.append(item) }
            return collected.sorted { $0.0 < $1.0 }.map(\.1)
        }

        return DNSReport(
            fakeIP: await fakeIP,
            nodes: nodes,
            probesAnswered: answers.filter { !$0.resolvers.isEmpty }.count
        )
    }

    /// 只有部分域名会进入 Fake-IP 池，因此检查两个常见的境外域名，任一命中即视为启用。
    private static func detectFakeIP() async -> DNSReport.FakeIP {
        async let first = dig(["A", "www.google.com"])
        async let second = dig(["A", "github.com"])
        let addresses = (await first + "\n" + (await second))
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter(IPAddressTools.isIPv4)
        if let fake = addresses.first(where: IPAddressTools.isFakeIP) { return .active(fake) }
        return addresses.isEmpty ? .unknown : .inactive
    }

    private static func queryTXT(_ name: String) async -> DNSProbeAnswer {
        DNSProbeAnswer.parse(await dig(["TXT", name]))
    }

    private static func dig(_ query: [String]) async -> String {
        let result = await ShellRunner.run("/usr/bin/dig", ["+short", "+time=3", "+tries=2"] + query, timeout: 8)
        return result.ok ? result.stdout : ""
    }
}
