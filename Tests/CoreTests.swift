import Foundation

// MARK: - 极简断言

final class Report: @unchecked Sendable {
    static let shared = Report()
    private let lock = NSLock()
    private var passed = 0
    private var failures: [String] = []

    func record(_ ok: Bool, _ message: String, line: Int) {
        lock.lock(); defer { lock.unlock() }
        if ok { passed += 1 } else { failures.append("第 \(line) 行：\(message)") }
    }

    func finish() -> Never {
        failures.forEach { print("✗ \($0)") }
        print(failures.isEmpty ? "✓ 全部通过：\(passed) 项" : "✗ \(failures.count) 项失败，\(passed) 项通过")
        exit(failures.isEmpty ? 0 : 1)
    }
}

func expect(_ condition: Bool, _ message: String, line: Int = #line) {
    Report.shared.record(condition, message, line: line)
}

func expectEqual<T: Equatable>(_ actual: T, _ expected: T, _ message: String, line: Int = #line) {
    Report.shared.record(actual == expected, "\(message)：得到 \(actual)，应为 \(expected)", line: line)
}

@main
struct CoreTests {
    static func main() async {
        ipAddressTests()
        routeTests()
        parserTests()
        gateTests()
        assessorTests()
        await withTaskGroup(of: Void.self) { group in
            for test in shellTests { group.addTask { await test() } }
        }
        await shellDescriptorLeakTest()
        await killSwitchFlowTests()
        Report.shared.finish()
    }

    // MARK: - IPAddressTools

    static func ipAddressTests() {
        typealias T = IPAddressTools
        expect(T.contains(cidr: "198.18.0.0/15", ip: "198.19.255.255"), "/15 上边界")
        expect(!T.contains(cidr: "198.18.0.0/15", ip: "198.20.0.0"), "/15 之外")
        expect(!T.contains(cidr: "10.0.0.0/8", ip: "100.0.0.1"), "字符串前缀相似但不在网段内")
        expect(T.contains(cidr: "0.0.0.0/0", ip: "8.8.8.8"), "/0 包含一切")
        expect(!T.contains(cidr: "0.0.0.0/0", ip: "::1"), "地址族不同")
        expect(T.contains(cidr: "1.2.3.4", ip: "1.2.3.4") && !T.contains(cidr: "1.2.3.4", ip: "1.2.3.5"), "裸地址等于主机路由")
        expect(T.contains(cidr: "2001:db8::/33", ip: "2001:db8:7fff::1"), "非整字节 IPv6 前缀内")
        expect(!T.contains(cidr: "2001:db8::/33", ip: "2001:db8:8000::1"), "非整字节 IPv6 前缀外")
        for bad in ["1.2.3.0/33", "1.2.3.0/-1", "1.2.3.0/+8", "1.2.3.0/", "1.2.3.0/8/8", "2001::/129", "abc", ""] {
            expect(CIDR(bad) == nil, "应拒绝无效 CIDR「\(bad)」")
        }
        for bad in ["1.2.3", "256.1.1.1", "1.2.3.4%en0", "1.2.3.4 5", "::g", ""] {
            expect(IPAddr(bad) == nil, "应拒绝无效地址「\(bad)」")
        }
        expectEqual(IPAddr("[2001:DB8:0:0::1]")?.description, "2001:db8::1", "方括号与规范化")
        expectEqual(IPAddr("fe80::1%en0"), IPAddr("fe80::1"), "忽略 IPv6 zone")
        expectEqual(IPAddr("::ffff:1.2.3.4")?.unmapped, IPAddr("1.2.3.4"), "IPv4 映射地址")

        expect(T.isDirectIPv6(egress: "2408:8207:1:2::aaaa", physical: ["fe80::1", "2408:8207:1:2:9:9:9:9"]), "同一 /64")
        expect(!T.isDirectIPv6(egress: "2408:8207:1:3::aaaa", physical: ["2408:8207:1:2::1"]), "相邻 /64")
        expect(T.isDirectIPv6(egress: "2408:8207:0001:0002::1", physical: ["2408:8207:1:2::2"]), "书写形式不同但字节相同")
        expect(!T.isDirectIPv6(egress: "fe80::1", physical: ["fe80::2"]), "链路本地不算出口")
        expect(!T.isDirectIPv6(egress: "1.2.3.4", physical: ["1.2.3.4"]), "IPv4 不适用")
        expect(!T.isDirectIPv6(egress: "2408::1", physical: []), "没有物理地址")

        expect(T.isFakeIP("198.18.0.120") && !T.isFakeIP("198.17.255.255"), "Fake-IP 段")
        expect(T.isPublicIPv4("100.63.0.1") && !T.isPublicIPv4("100.64.0.1"), "CGNAT 边界")
        expect(T.isPublicIPv4("172.32.0.1") && !T.isPublicIPv4("172.31.0.1"), "RFC1918 边界")
        expect(T.isGlobalUnicastIPv6("3fff::1") && !T.isGlobalUnicastIPv6("fd00::1"), "2000::/3 边界")
        expect(T.isRoutableInterfaceAddress("192.168.1.2") && !T.isRoutableInterfaceAddress("169.254.1.2"), "自动私有地址不可路由")
        expectEqual(T.firstPublicIP(in: "当前 IP：1.2.3.4  来自于：中国", family: .v4), "1.2.3.4", "从中文文本提取")
        expectEqual(T.firstPublicIP(in: "1.2.3.4", family: .v6), nil, "地址族必须匹配")
    }

    // MARK: - 路由表

    static let tunnelTable = """
    Routing tables

    Internet:
    Destination        Gateway            Flags               Netif Expire
    default            192.168.1.1        UGScg                 en0
    1                  198.18.0.1         UGSc                utun7
    2/7                198.18.0.1         UGSc                utun7
    4/6                198.18.0.1         UGSc                utun7
    8/5                198.18.0.1         UGSc                utun7
    16/4               198.18.0.1         UGSc                utun7
    32/3               198.18.0.1         UGSc                utun7
    64/2               198.18.0.1         UGSc                utun7
    128.0/1            198.18.0.1         UGSc                utun7
    169.254            link#15            UCS                   en0      !
    192.168.1          link#15            UCS                   en0      !

    Internet6:
    Destination                             Gateway                                 Flags               Netif Expire
    default                                 fe80::%utun0                            UGcIg               utun0
    default                                 fe80::1%en0                             UGcg                  en0
    fe80::%en0/64                           link#15                                 UCI                   en0
    """

    static func routeTests() {
        let routes = RouteTable.parse(netstat: tunnelTable)
        expectEqual(RouteTable.parseDestination("169.254", family: .v4), CIDR("169.254.0.0/16"), "两段缩写")
        expectEqual(RouteTable.parseDestination("2/7", family: .v4), CIDR("2.0.0.0/7"), "带前缀的缩写")
        expectEqual(RouteTable.parseDestination("fe80::%en0/64", family: .v6), CIDR("fe80::/64"), "带 zone 的 IPv6")
        expectEqual(RouteTable.capture(family: .v4, routes: routes), .captured(["utun7"]), "更具体的路由覆盖物理默认路由")
        expectEqual(RouteTable.capture(family: .v6, routes: routes), .bypass(["en0"]), "系统 utun 的 scoped 默认路由不算接管")
        expectEqual(RouteTable.capture(family: .v6, routes: []), .none, "没有路由")
        let split = routes.filter { $0.destination != CIDR("64.0.0.0/2") }
        expectEqual(RouteTable.capture(family: .v4, routes: split), .partial(tunnel: ["utun7"], physical: ["en0"]), "分流")
        expect(InterfaceKind(name: "bridge100") == .other && InterfaceKind(name: "en10") == .physical, "接口分类")
    }

    // MARK: - 解析器

    static func parserTests() {
        let akamai = DNSProbeAnswer.parse("\"ip\" \"9.9.9.9\"\n\"ns\" \"8.8.4.4\"\n\"ecs\" \"9.9.9.0/24/24\"\n")
        expectEqual(akamai, DNSProbeAnswer(resolvers: ["8.8.4.4"], clientSubnets: ["9.9.9.0/24"]), "Akamai 应答")
        let google = DNSProbeAnswer.parse("\"8.8.8.8\"\n\"edns0-client-subnet 1.2.3.0/24\"\n")
        expectEqual(google, DNSProbeAnswer(resolvers: ["8.8.8.8"], clientSubnets: ["1.2.3.0/24"]), "Google 应答")
        expectEqual(DNSProbeAnswer.parse(";; connection timed out; no servers could be reached"), DNSProbeAnswer(), "dig 错误输出")
        expectEqual(DNSProbeAnswer.parse("\"ecs\" \"0.0.0.0/0/0\"").clientSubnets, [], "隐藏的 ECS")

        let host = ICECandidate(sdp: "candidate:1 1 UDP 2113937151 a1b2-c3.local 5000 typ host generation 0")
        expect(host?.kind == .host && host?.isMDNS == true && host?.isPublic == false, "mDNS 候选")
        let reflexive = ICECandidate(sdp: "a=candidate:2 1 udp 1677 2408:8207::5 61000 typ srflx raddr :: rport 0")
        expect(reflexive?.kind == .srflx && reflexive?.isIPv6 == true && reflexive?.isPublic == true, "IPv6 srflx 候选")
        expect(ICECandidate(sdp: "candidate:1 1 udp") == nil, "残缺候选")

        let scutil = """
        DNS configuration
        resolver #1
          nameserver[0] : 114.114.114.114
          nameserver[1] : 2400:3200::1
        resolver #2
          domain   : corp.example
          nameserver[0] : 10.0.0.1
        DNS configuration (for scoped queries)
        resolver #1
          nameserver[0] : 9.9.9.9
        """
        expectEqual(ScutilDNS.parse(scutil), [
            .init(address: "114.114.114.114", domain: nil), .init(address: "2400:3200::1", domain: nil),
            .init(address: "10.0.0.1", domain: "corp.example"),
        ], "scutil 解析")
        expectEqual(CloudflareTrace.parse("ip=1.1.1.1\ncolo=NRT\n")["colo"], "NRT", "trace 解析")
        expectEqual(Flag.emoji("jp"), "🇯🇵", "国旗")
    }

    // MARK: - KillSwitchGate

    static func gateTests() {
        typealias Gate = KillSwitchGate
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }
        func isRecheck(_ decision: Gate.Decision, _ key: String) -> Bool {
            if case .recheck(let violation, let delay) = decision { return violation.key == key && delay == 2 }
            return false
        }
        func isTrigger(_ decision: Gate.Decision, _ key: String) -> Bool {
            if case .trigger(let violation, _) = decision { return violation.key == key }
            return false
        }
        let leak = LeakFacts(ipv6Egress: .hit("x"), dnsECS: .clear, webRTC: .clear, egressCountries: ["JP"])
        let clean = LeakFacts(ipv6Egress: .clear, dnsECS: .clear, webRTC: .clear, egressCountries: ["JP"])
        let on = KillSwitchConfig(enabled: true, countdownSeconds: 5)

        expect(!KillSwitchConfig().enabled, "总开关默认关闭")
        var gate = Gate()
        expectEqual(gate.evaluate(leak, config: KillSwitchConfig(), now: at(0)), .disabled, "关闭时不判定")
        expect(isRecheck(gate.evaluate(leak, config: on, now: at(1)), ViolationKey.ipv6Egress), "关闭期间的命中不计入，首次命中只复检")
        expectEqual(gate.evaluate(clean, config: on, now: at(3)), .idle, "恢复正常后清零")
        expect(isRecheck(gate.evaluate(leak, config: on, now: at(5)), ViolationKey.ipv6Egress), "不连续的命中重新计数")
        let decision = gate.evaluate(leak, config: on, now: at(8))
        expect(isTrigger(decision, ViolationKey.ipv6Egress), "连续两次命中触发")
        if case .trigger(_, let countdown) = decision { expectEqual(countdown, 5, "使用配置的倒计时") }

        gate = Gate()
        var dnsLeak = clean
        dnsLeak.dnsECS = .hit("y")
        _ = gate.evaluate(leak, config: on, now: at(0))
        expect(isRecheck(gate.evaluate(dnsLeak, config: on, now: at(3)), ViolationKey.dnsECS), "两次命中必须是同一违规")

        gate = Gate()
        _ = gate.evaluate(leak, config: on, now: at(0))
        expect(isRecheck(gate.evaluate(LeakFacts(), config: on, now: at(3)), ViolationKey.ipv6Egress), "复检无结论时继续复检，不触发")
        expect(isRecheck(gate.evaluate(leak, config: on, now: at(60)), ViolationKey.ipv6Egress), "间隔过久的命中不算连续")

        gate = Gate()
        _ = gate.evaluate(leak, config: on, now: at(0))
        _ = gate.evaluate(leak, config: on, now: at(2))
        gate.userCancelled(ViolationKey.ipv6Egress, now: at(3))
        expectEqual(gate.evaluate(leak, config: on, now: at(10)), .coolingDown(until: at(23)), "取消后冷却 20 秒")
        expectEqual(gate.evaluate(leak, config: on, now: at(30)), .idle, "同一违规静默")
        _ = gate.evaluate(dnsLeak, config: on, now: at(40))
        expect(isTrigger(gate.evaluate(dnsLeak, config: on, now: at(42)), ViolationKey.dnsECS), "其他违规不受静默影响")
        _ = gate.evaluate(leak, config: on, now: at(604))
        expect(isTrigger(gate.evaluate(leak, config: on, now: at(606)), ViolationKey.ipv6Egress), "10 分钟后静默失效")

        func triggers(_ facts: LeakFacts, _ config: KillSwitchConfig) -> String? {
            var gate = Gate()
            _ = gate.evaluate(facts, config: config, now: at(0))
            if case .trigger(let violation, _) = gate.evaluate(facts, config: config, now: at(2)) { return violation.key }
            return nil
        }
        var china = clean
        china.egressCountries = ["CN"]
        var config = on
        expectEqual(triggers(china, on), ViolationKey.cnEgress, "回落国内直连")
        config.lockedCountry = "cn"
        expectEqual(triggers(china, config), nil, "锁定 CN 时国内出口不是违规")
        config.lockedCountry = " us "
        expectEqual(triggers(clean, config), ViolationKey.countryMismatch, "锁定国家不符（规范化大小写与空格）")
        for invalid in ["UK", "XX", "USA", "1A", "J", ""] {
            config.lockedCountry = invalid
            expectEqual(triggers(clean, config), nil, "无效代码「\(invalid)」不生效")
        }
        expectEqual(triggers(LeakFacts(), on), nil, "全部未知时不触发")

        var weak = clean
        weak.strict = [StrictSignal(key: "strict_dns", title: "s", signal: .hit("s"))]
        weak.probesFailed = .hit("p")
        expectEqual(triggers(weak, on), nil, "本地推断与探针失败默认不触发")
        config = on
        config.strictMode = true
        expectEqual(triggers(weak, config), "strict_dns", "严格模式")
        config = on
        config.failClosed = true
        expectEqual(triggers(weak, config), ViolationKey.probesFailed, "fail-closed")
    }

    // MARK: - 判定逻辑

    static func egress(system: String?, _ systemCountry: String?, proxy: String? = nil, _ proxyCountry: String? = nil,
                       tunnel: Bool, domestic: String? = nil) -> EgressReport {
        func path(_ ip: String?, _ country: String?) -> PathEgress {
            var geo = GeoInfo(ip: ip ?? "")
            geo.countryCode = country
            return PathEgress(ip: ip, sources: [], geo: country == nil ? nil : geo)
        }
        return EgressReport(
            system: path(system, systemCountry), proxy: proxy.map { path($0, proxyCountry) }, ipv6: path(nil, nil),
            ipv6Status: .unavailable, domesticView: domestic, ipinfo: .unknown, risk: nil,
            proxyConfigured: proxy != nil, tunnelActive: tunnel
        )
    }

    static func assessorTests() {
        let proxyOnly = egress(system: "1.1.1.2", "CN", proxy: "5.5.5.5", "JP", tunnel: false)
        expectEqual(proxyOnly.guardedCountries, ["JP"], "仅系统代理时，终端直连国内不算回落")
        expectEqual(proxyOnly.primary.ip, "5.5.5.5", "仅系统代理时以浏览器出口为主")
        let tunnel = egress(system: "1.1.1.2", "CN", proxy: "5.5.5.5", "JP", tunnel: true)
        expectEqual(tunnel.guardedCountries, ["CN", "JP"], "TUN 接管时两条路径都受保护")

        var chinaGeo = GeoInfo(ip: "1.1.1.9")
        chinaGeo.countryCode = "CN"
        func dns(fakeIP: DNSReport.FakeIP) -> DNSReport {
            DNSReport(fakeIP: fakeIP, nodes: [DNSNode(role: .resolver, value: "1.1.1.9", geo: chinaGeo)], probesAnswered: 1)
        }
        let overseas = egress(system: "5.5.5.5", "JP", tunnel: true)
        if case .leak = Assessor.dnsVerdict(dns(fakeIP: .inactive), egress: overseas) {} else { expect(false, "境外出口 + 国内解析应为泄露") }
        if case .domesticInconclusive = Assessor.dnsVerdict(dns(fakeIP: .active("198.18.0.1")), egress: overseas) {} else {
            expect(false, "Fake-IP 下国内上游不应直接判定泄露")
        }
        expectEqual(Assessor.dnsVerdict(dns(fakeIP: .inactive), egress: egress(system: "1.1.1.2", "CN", tunnel: false)), .domesticExpected, "国内出口 + 国内解析")

        func rtc(_ ip: String) -> WebRTCReport {
            WebRTCReport(completion: .complete, candidates: [ICECandidate(sdp: "candidate:1 1 udp 1 \(ip) 1 typ srflx")!])
        }
        func verdict(_ report: WebRTCReport, _ egress: EgressReport, _ physical: [String] = []) -> WebRTCVerdict {
            Assessor.webRTCVerdict(report, egress: egress, physicalIPv6: physical)
        }
        expectEqual(verdict(rtc("5.5.5.5"), overseas), .matchesEgress, "STUN 与出口一致")
        if case .mismatch = verdict(rtc("6.6.6.6"), overseas) {} else { expect(false, "不同节点只算不一致") }
        if case .leak = verdict(rtc("1.1.1.2"), proxyOnly) {} else { expect(false, "WebRTC 绕过系统代理") }
        if case .leak = verdict(rtc("2408:1:1:1::5"), overseas, ["2408:1:1:1::9"]) {} else { expect(false, "WebRTC IPv6 /64 匹配") }
        if case .leak = verdict(rtc("1.1.1.2"), egress(system: "5.5.5.5", "JP", tunnel: true, domestic: "1.1.1.2")) {} else {
            expect(false, "STUN 命中真实出口")
        }
        expectEqual(verdict(WebRTCReport(completion: .complete, candidates: []), overseas), .noPublicAddress, "没有公网候选")

        let v6 = PathEgress(ip: "2a02::1", sources: [
            SourceResult(name: "a", ip: "2a02::1", error: nil, latencyMs: 1), SourceResult(name: "b", ip: "2408:1:1:1::5", error: nil, latencyMs: 1),
        ])
        expectEqual(v6.distinctIPs.count, 2, "保留全部观测到的 IPv6")

        // 真实案例：数据源均未标记，但 AS212238 属于机房服务商。
        var datacamp = GeoInfo(ip: "9.9.9.9")
        datacamp.hasTypeFlags = true
        datacamp.asn = 212238
        datacamp.isp = "Datacamp Limited"
        expectEqual(datacamp.types, [.datacenter], "漏标的机房网段不能显示为住宅")
        datacamp.asn = 2516
        datacamp.isp = "KDDI CORPORATION"
        expectEqual(datacamp.types, [.residential], "普通运营商推测为住宅")

        // 所有探针失败：不得给出"无泄露"的结论。
        var snapshot = DiagnosticsSnapshot()
        snapshot.egress = egress(system: nil, nil, tunnel: true)
        expectEqual(Assessor.facts(from: snapshot).ipv6Egress, .unknown, "全部失败时 IPv6 结论未知")
        expectEqual(Assessor.facts(from: DiagnosticsSnapshot()), LeakFacts(), "未探测的维度保持未知")
    }

    // MARK: - ShellRunner

    static let shellTests: [@Sendable () async -> Void] = [
        {
            let result = await ShellRunner.run("/bin/sh", ["-c", "echo out; echo err >&2; exit 3"])
            expectEqual(result.stdout, "out\n", "标准输出")
            expectEqual(result.stderr, "err\n", "标准错误")
            expectEqual(result.exitCode, 3, "退出码")
            expect(result.outcome == .exited && !result.ok, "正常退出但非零")
        },
        {
            let result = await ShellRunner.run("/usr/bin/head", ["-c", "5000000", "/dev/zero"])
            expectEqual(result.stdout.utf8.count, 5_000_000, "大输出不死锁且完整")
        },
        {
            let result = await ShellRunner.run("/usr/bin/env", [], environment: [
                "http_proxy": "a", "HTTPS_PROXY": "b", "All_Proxy": "c", "NO_PROXY": "d", "KEEP_ME": "1",
            ])
            expect(!result.stdout.lowercased().contains("_proxy"), "子进程看不到代理变量")
            expect(result.stdout.contains("KEEP_ME=1"), "其他变量保留")
        },
        {
            let result = await ShellRunner.run("/nonexistent/binary")
            expectEqual(result.outcome, .launchFailed, "启动失败立即返回")
        },
        {
            let (result, elapsed) = await timed { await ShellRunner.run("/bin/sleep", ["30"], timeout: 0.5) }
            expect(result.outcome == .timedOut && elapsed < 1.4, "SIGTERM 即可结束（\(elapsed)s）")
        },
        {
            // 忽略 SIGTERM 且自身不派生子进程，只能由 SIGKILL 结束。
            let (result, elapsed) = await timed {
                await ShellRunner.run("/bin/sh", ["-c", "trap '' TERM; while :; do :; done"], timeout: 0.5)
            }
            expect(result.outcome == .timedOut && elapsed > 1.3 && elapsed < 2.4, "升级到 SIGKILL（\(elapsed)s）")
        },
        {
            // 主进程被杀后，孙进程仍握着管道写端。
            let (result, elapsed) = await timed {
                await ShellRunner.run("/bin/sh", ["-c", "trap '' TERM; sleep 8; :"], timeout: 0.5)
            }
            expect(result.outcome == .timedOut && elapsed < 3.5, "孙进程占用管道不会挂起（\(elapsed)s）")
        },
        {
            let (result, elapsed) = await timed { await ShellRunner.run("/bin/sh", ["-c", "sleep 8 & echo done"]) }
            expect(result.ok && result.stdout == "done\n" && elapsed < 2.5, "后台孙进程不拖延正常返回（\(elapsed)s）")
        },
        {
            let (result, elapsed) = await timed { await ShellRunner.run("/usr/bin/yes", [], timeout: 1) }
            expect(result.outcome == .timedOut && elapsed < 3.5, "无限输出不会饿死超时定时器（\(elapsed)s）")
            expect(result.stdout.utf8.count <= 8 * 1024 * 1024, "输出有上限")
        },
        {
            let task = Task { await ShellRunner.run("/bin/sleep", ["30"]) }
            try? await Task.sleep(nanoseconds: 200_000_000)
            let (result, elapsed) = await timed { task.cancel(); return await task.value }
            expect(result.outcome == .cancelled && elapsed < 1.5, "取消任务会结束子进程（\(elapsed)s）")
        },
    ]

    static func timed<T>(_ body: () async -> T) async -> (T, TimeInterval) {
        let start = Date()
        let value = await body()
        return (value, Date().timeIntervalSince(start))
    }

    static func shellDescriptorLeakTest() async {
        func openDescriptors() -> Int { (0..<1024).filter { fcntl($0, F_GETFD) != -1 }.count }
        _ = await ShellRunner.run("/usr/bin/true")
        try? await Task.sleep(nanoseconds: 100_000_000)
        let before = openDescriptors()
        await withTaskGroup(of: Bool.self) { group in
            for index in 0..<60 {
                group.addTask { await ShellRunner.run("/bin/echo", ["\(index)"]).stdout == "\(index)\n" }
            }
            for await ok in group { expect(ok, "并发执行输出互不串扰") }
        }
        try? await Task.sleep(nanoseconds: 200_000_000)
        expect(openDescriptors() <= before + 2, "没有泄漏文件描述符：\(before) → \(openDescriptors())")
    }

    // MARK: - 断网 / 恢复流程（假链路，不影响真实网络）

    @MainActor
    static func killSwitchFlowTests() async {
        let suite = "netguard.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let link = FakeLink(defaults: defaults)
        let service = KillSwitchService(link: link, defaults: defaults, settleAttempts: 1)
        let controller = KillSwitchController(service: service, tick: 30_000_000)
        controller.includeWired = { true }
        let config = KillSwitchConfig(enabled: true, countdownSeconds: 3)
        let leak = LeakFacts(ipv6Egress: .hit("x"))
        var rechecks = 0
        controller.onRecheckNeeded = { _, _ in rechecks += 1 }

        // 触发 → 倒计时 → 断网
        controller.ingest(leak, config: config)
        expect(rechecks == 1 && controller.phase == .idle, "首次命中只请求复检")
        controller.ingest(leak, config: config)
        if case .countdown(_, let remaining) = controller.phase { expectEqual(remaining, 3, "倒计时开始") } else { expect(false, "应进入倒计时") }
        let engaged = await wait { if case .engaged = controller.phase { return true } else { return false } }
        expect(engaged, "倒计时结束后完成断网")
        expect(link.wifiOff == ["en0"] && link.servicesOff == ["USB 10/100/1000 LAN", "以太网'; rm -rf /"], "Wi-Fi 与有线均已断开")
        expect(link.journalExistedBeforeCut, "断网前已写入恢复日志")
        expect(!link.sawCancellation, "断网命令没有运行在被取消的任务里")
        if case .engaged(let state) = controller.phase { expect(state.isComplete, "断网完整") }

        // 模拟崩溃后重启：新的实例从日志恢复横幅
        let relaunched = KillSwitchController(service: KillSwitchService(link: link, defaults: defaults, settleAttempts: 1))
        await relaunched.recoverIfNeeded()
        if case .engaged(let state) = relaunched.phase { expectEqual(state.reason, "IPv6 直连泄露", "重启后保留原因") } else { expect(false, "重启后应显示恢复横幅") }

        // 授权失败时保留待恢复项
        link.denyAuthorization = true
        await relaunched.restore()
        if case .engaged(let state) = relaunched.phase {
            expect(!state.notes.isEmpty && link.wifiOff.isEmpty && link.servicesOff.count == 2, "部分恢复时保留横幅")
        } else { expect(false, "授权失败后仍应可重试") }
        link.denyAuthorization = false
        await relaunched.restore()
        if case .coolingDown = relaunched.phase {} else { expect(false, "恢复后进入冷却") }
        expect(link.servicesOff.isEmpty, "有线已恢复")
        let remainingJournal = await service.journal
        expect(remainingJournal == nil, "恢复后清除日志")
        for _ in 0..<3 { relaunched.ingest(leak, config: config) }
        if case .coolingDown = relaunched.phase {} else { expect(false, "冷却期间不会再次断网") }

        // 取消倒计时
        let cancelling = KillSwitchController(service: service, tick: 30_000_000)
        cancelling.ingest(leak, config: config)
        cancelling.ingest(leak, config: config)
        cancelling.cancelCountdown()
        try? await Task.sleep(nanoseconds: 200_000_000)
        expect(link.wifiOff.isEmpty, "取消后没有断网")
        if case .coolingDown = cancelling.phase {} else { expect(false, "取消后进入冷却") }

        // 断网不完整
        link.residual = ["en7"]
        let partial = KillSwitchController(service: service, tick: 30_000_000)
        partial.emergencyDisconnect()
        _ = await wait { if case .engaged = partial.phase { return true } else { return false } }
        if case .engaged(let state) = partial.phase { expectEqual(state.residualInterfaces, ["en7"], "报告残留网卡") } else { expect(false, "手动断网") }

        // 接口已拔出：恢复流程不能卡死
        link.residual = []
        link.unplugAll()
        await partial.restore()
        if case .coolingDown = partial.phase {} else { expect(false, "设备已拔出时仍能完成恢复") }
    }

    @MainActor
    static func wait(_ condition: () -> Bool) async -> Bool {
        for _ in 0..<100 {
            if condition() { return true }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        return false
    }
}

final class FakeLink: LinkControlling, @unchecked Sendable {
    private let lock = NSLock()
    private let defaults: UserDefaults
    private var wifi: [String: Bool] = ["en0": true]
    private var wired: [String: Bool] = ["USB 10/100/1000 LAN": true, "以太网'; rm -rf /": true]
    private(set) var journalExistedBeforeCut = true
    private(set) var sawCancellation = false
    var denyAuthorization = false
    var residual: [String] = []

    init(defaults: UserDefaults) { self.defaults = defaults }

    private func locked<T>(_ body: () -> T) -> T { lock.lock(); defer { lock.unlock() }; return body() }

    var wifiOff: [String] { locked { wifi.filter { !$0.value }.map(\.key).sorted() } }
    var servicesOff: [String] { locked { wired.filter { !$0.value }.map(\.key).sorted() } }
    func unplugAll() { locked { wifi = [:]; wired = [:] } }

    private func noteCut() {
        if defaults.data(forKey: "killSwitch.recoveryJournal") == nil { journalExistedBeforeCut = false }
        if Task.isCancelled { sawCancellation = true }
    }

    func poweredWiFiInterfaces() async -> [String] { locked { wifi.filter(\.value).map(\.key).sorted() } }
    func isWiFiOff(_ interface: String) async -> Bool { locked { wifi[interface] == false } }
    func setWiFi(_ interface: String, on: Bool) async {
        locked { if !on { noteCut() }; if wifi[interface] != nil { wifi[interface] = on } }
    }
    func activeWiredServices() async -> [String] { locked { wired.filter(\.value).map(\.key).sorted() } }
    func isServiceOff(_ service: String) async -> Bool { locked { wired[service] == false } }
    func setServices(_ services: [String], enabled: Bool) async -> String? {
        locked {
            guard !services.isEmpty else { return nil }
            if denyAuthorization { return "未获得管理员授权" }
            if !enabled { noteCut() }
            for service in services where wired[service] != nil { wired[service] = enabled }
            return nil
        }
    }
    func routablePhysicalInterfaces() -> [String] { locked { residual } }
}
