import AppKit
import SwiftUI

// MARK: - IP 出口与纯净度

struct EgressTab: View {
    let egress: EgressReport?

    var body: some View {
        if let egress {
            VStack(spacing: 14) {
                primaryCard(egress)
                if let risk = egress.risk { riskCard(risk, ipinfo: egress.ipinfo) }
                pathsCard(egress)
                ipv6Card(egress)
            }
        } else {
            EmptyHint(text: "正在检测出口…")
        }
    }

    private func primaryCard(_ egress: EgressReport) -> some View {
        let path = egress.primary
        let geo = path.geo
        return Card("主出口", symbol: "globe.asia.australia", trailing: AnyView(TypeBadges(types: geo?.types ?? []))) {
            HStack(spacing: 12) {
                Text(Flag.emoji(geo?.countryCode)).font(.system(size: 34))
                VStack(alignment: .leading, spacing: 2) {
                    Text(path.ip ?? "未能获取").font(.title3.monospaced().bold()).textSelection(.enabled)
                    Text(geo?.location ?? "位置未知").foregroundStyle(.secondary)
                }
            }
            Divider()
            InfoRow(label: "ISP", value: geo?.isp ?? "—")
            InfoRow(label: "ASN", value: geo.map { $0.asnText.isEmpty ? "—" : $0.asnText } ?? "—")
            InfoRow(label: "网络类型", value: geo?.types.map(\.explanation).joined(separator: "；") ?? "—")
            InfoRow(label: "时区", value: Self.timezoneText(geo?.timezone))
            InfoRow(label: "数据来源", value: geo?.providers.joined(separator: "、") ?? "—")
        }
    }

    private func riskCard(_ risk: RiskAssessment, ipinfo: RateLimitProbe) -> some View {
        Card("风险评分", symbol: "speedometer",
             trailing: AnyView(Pill(text: "\(risk.score) / 100 · \(risk.level)", color: risk.severity.color))) {
            ForEach(risk.factors, id: \.self) { Text("• \($0)").fixedSize(horizontal: false, vertical: true) }
            Divider()
            InfoRow(label: "ipinfo.io", value: Self.rateLimitText(ipinfo))
            Text("评分由 NetGuard 按上述因素累加得出，仅供参考。").font(.caption).foregroundStyle(.secondary)
        }
    }

    private func pathsCard(_ egress: EgressReport) -> some View {
        Card("出口路径对比", symbol: "arrow.triangle.branch",
             trailing: egress.pathsDisagree ? AnyView(Pill(text: "不一致", color: .orange)) : nil) {
            PathView(title: "系统路由 / TUN（终端程序）", path: egress.system)
            Divider()
            if let proxy = egress.proxy {
                PathView(title: "系统代理（浏览器）", path: proxy)
            } else {
                InfoRow(label: "系统代理", value: egress.proxyConfigured ? "仅配置了 PAC，无法直接探测" : "未启用")
            }
            Divider()
            InfoRow(label: "国内站点视角", value: egress.domesticView ?? "未获取", monospaced: egress.domesticView != nil)
            Text("使用规则分流时，国内站点看到真实 IP 属于正常现象。").font(.caption).foregroundStyle(.secondary)
        }
    }

    private func ipv6Card(_ egress: EgressReport) -> some View {
        Card("IPv6 出口", symbol: "6.circle",
             trailing: AnyView(Pill(text: egress.ipv6Status.label, color: egress.ipv6Status.severity.color))) {
            if case .directLeak(let reason) = egress.ipv6Status { Text(reason).foregroundStyle(.red) }
            PathView(title: "纯 IPv6 探测（curl -6）", path: egress.ipv6)
        }
    }

    private static func timezoneText(_ remote: String?) -> String {
        let local = TimeZone.current
        guard let remote, let zone = TimeZone(identifier: remote) else { return "本机 \(local.identifier)，出口未知" }
        let hours = Double(zone.secondsFromGMT() - local.secondsFromGMT()) / 3600
        if hours == 0 { return "一致（本机 \(local.identifier)，出口 \(remote)）" }
        return "不一致：本机 \(local.identifier)，出口 \(remote)，相差 \(String(format: "%+g", hours)) 小时"
    }

    private static func rateLimitText(_ probe: RateLimitProbe) -> String {
        switch probe {
        case .normal: return "正常，未见高共享迹象"
        case .limited: return "HTTP 429：出口可能被大量用户共享"
        case .unknown: return "未能检测"
        }
    }
}

struct TypeBadges: View {
    let types: [NetworkType]

    var body: some View {
        HStack(spacing: 5) {
            ForEach(types, id: \.self) { type in
                Pill(text: type.rawValue, color: color(type)).help(type.explanation)
            }
        }
    }

    private func color(_ type: NetworkType) -> Color {
        switch type {
        case .residential: return .green
        case .mobile: return .blue
        case .datacenter: return .orange
        case .vpnProxy: return .purple
        case .unknown: return .secondary
        }
    }
}

struct PathView: View {
    let title: String
    let path: PathEgress

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).fontWeight(.medium)
                Spacer()
                Text(path.ip.map { "\(Flag.emoji(path.geo?.countryCode)) \($0)" } ?? "无出口")
                    .monospaced().textSelection(.enabled).lineLimit(1).truncationMode(.middle)
            }
            ForEach(path.sources) { source in
                HStack {
                    Image(systemName: source.ip == nil ? "minus.circle" : "checkmark.circle.fill")
                        .foregroundStyle(source.ip == nil ? Color.secondary : Color.green)
                    Text(source.name)
                    Spacer()
                    Text(source.ip ?? source.error ?? "—").monospaced().lineLimit(1).truncationMode(.middle)
                    Text(source.latencyMs.map { "\($0) ms" } ?? "").monospacedDigit().frame(width: 64, alignment: .trailing)
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - DNS

struct DNSTab: View {
    let dns: DNSReport?
    let egress: EgressReport?
    let local: LocalDiagnostics?

    var body: some View {
        VStack(spacing: 14) {
            if let dns {
                let verdict = Assessor.dnsVerdict(dns, egress: egress)
                Card("检测结论", symbol: "checkmark.seal",
                     trailing: AnyView(Pill(text: verdict.short, color: verdict.severity.color))) {
                    Text(verdict.label).fixedSize(horizontal: false, vertical: true)
                    InfoRow(label: "Fake-IP 劫持", value: dns.fakeIP.label)
                }
                Card("权威 DNS 看到的来源", symbol: "server.rack") {
                    if dns.nodes.isEmpty { EmptyHint(text: "权威探针没有返回结果。") }
                    ForEach(dns.nodes) { node in
                        HStack(alignment: .firstTextBaseline) {
                            Text(Flag.emoji(node.geo?.countryCode))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(node.value).monospaced().textSelection(.enabled)
                                Text([node.geo?.location, node.geo?.isp].compactMap { $0 }.joined(separator: " · "))
                                    .font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Pill(text: node.role.rawValue, color: node.geo?.isChina == true ? .orange : .secondary)
                        }
                    }
                }
            } else {
                EmptyHint(text: "正在检测 DNS…")
            }
            if let local {
                Card("系统 DNS 配置", symbol: "list.bullet.rectangle",
                     trailing: AnyView(Text(local.dnsSource).font(.caption).foregroundStyle(.secondary))) {
                    if local.dnsServers.isEmpty { EmptyHint(text: "未读取到 DNS 服务器。") }
                    ForEach(local.dnsServers) { server in
                        HStack {
                            Text(server.address).monospaced().textSelection(.enabled)
                            if let domain = server.domain {
                                Text("仅用于 \(domain)").font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let name = server.domesticOperator { Pill(text: "国内 · \(name)", color: .orange) }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - 本地网卡与路由

struct LocalTab: View {
    let local: LocalDiagnostics?

    var body: some View {
        if let local {
            VStack(spacing: 14) {
                Card("路由接管", symbol: "arrow.triangle.swap") {
                    routeRow("IPv4", local.ipv4Routes, protected: local.isProtected)
                    routeRow("IPv6 (2000::/3)", local.ipv6Routes, protected: local.isProtected)
                    Text("按最长前缀匹配对公网地址采样得出，已排除仅对特定接口生效的路由。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                interfaceCard("物理网卡", "cable.connector", local.physical, empty: "没有活跃的物理网卡。")
                interfaceCard("隧道接口", "lock.shield", local.tunnels, empty: "没有活跃的代理或 VPN 隧道。")
                Card("系统代理", symbol: "arrow.left.arrow.right",
                     trailing: AnyView(Pill(text: local.proxy.isEnabled ? "已启用" : "未启用",
                                            color: local.proxy.isEnabled ? .green : .secondary))) {
                    Text(local.proxy.summary).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    if !local.proxy.exceptions.isEmpty {
                        InfoRow(label: "排除列表", value: local.proxy.exceptions.joined(separator: "、"))
                    }
                }
            }
        } else {
            EmptyHint(text: "正在读取本地网络…")
        }
    }

    private func routeRow(_ name: String, _ capture: RouteCapture, protected: Bool) -> some View {
        let color: Color
        switch capture {
        case .captured: color = .green
        case .partial: color = .orange
        case .bypass: color = protected ? .orange : .secondary
        case .none: color = .secondary
        }
        return HStack(alignment: .firstTextBaseline) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(name).frame(width: 130, alignment: .leading)
            Text(capture.label).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }

    private func interfaceCard(_ title: String, _ symbol: String, _ items: [NetInterface], empty: String) -> some View {
        Card(title, symbol: symbol) {
            if items.isEmpty { EmptyHint(text: empty) }
            ForEach(items) { item in
                if item.id != items.first?.id { Divider() }
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(item.name) · \(item.displayName)").fontWeight(.medium)
                        ForEach(item.ipv4 + item.ipv6, id: \.self) { address in
                            Text(address).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                    Spacer()
                    if item.kind == .physical, !item.globalIPv6.isEmpty { Pill(text: "公网 IPv6", color: .orange) }
                }
            }
        }
    }
}

// MARK: - WebRTC 与延迟

struct WebRTCTab: View {
    let snapshot: DiagnosticsSnapshot

    var body: some View {
        VStack(spacing: 14) {
            webRTCCard
            Card("浏览器在线检测", symbol: "safari") {
                Text("内置探针使用 WebKit。Chrome、Firefox 的策略可能不同，请在你常用的浏览器中复核。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    ForEach(WebRTCProbeService.onlineTests, id: \.title) { item in
                        Button(item.title) { NSWorkspace.shared.open(item.url) }
                    }
                }
            }
            connectivityCard
        }
    }

    @ViewBuilder private var webRTCCard: some View {
        if let report = snapshot.webRTC {
            let verdict = Assessor.webRTCVerdict(
                report, egress: snapshot.egress, physicalIPv6: snapshot.local?.physicalGlobalIPv6 ?? []
            )
            Card("WebRTC 检测", symbol: "video",
                 trailing: AnyView(Pill(text: verdict.short, color: verdict.severity.color))) {
                Text(verdict.label).fixedSize(horizontal: false, vertical: true)
                if !report.candidates.isEmpty { Divider() }
                ForEach(report.candidates, id: \.self) { candidate in
                    HStack {
                        Pill(text: candidate.kind.rawValue, color: .blue)
                        Text(candidate.address).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Spacer()
                        Text(describe(candidate, report)).font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
        } else {
            Card("WebRTC 检测", symbol: "video") { EmptyHint(text: "正在收集 ICE 候选…") }
        }
    }

    private func describe(_ candidate: ICECandidate, _ report: WebRTCReport) -> String {
        if candidate.isMDNS { return "mDNS 匿名地址" }
        guard candidate.isPublic else { return "局域网地址" }
        let geo = report.geo[candidate.address]
        return "公网 \(candidate.isIPv6 ? "IPv6" : "IPv4") \(Flag.emoji(geo?.countryCode)) \(geo?.isp ?? "")"
    }

    private var connectivityCard: some View {
        let report = snapshot.connectivity
        return Card("连通性与延迟", symbol: "bolt.horizontal",
                    trailing: report.map { AnyView(Text($0.viaProxy ? "经系统代理" : "经系统路由").font(.caption).foregroundStyle(.secondary)) }) {
            if let report {
                ForEach(report.endpoints) { item in
                    HStack {
                        Image(systemName: item.severity.symbol).foregroundStyle(item.severity.color)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.name)
                            Text(item.host).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(item.note).font(.callout).foregroundStyle(.secondary)
                        Text(item.status.map { "HTTP \($0)" } ?? "—").monospacedDigit().frame(width: 72, alignment: .trailing)
                        Text(item.ttfbMs.map { "\($0) ms" } ?? "—").monospacedDigit().frame(width: 70, alignment: .trailing)
                    }
                }
                Text("耗时为首字节时间（TTFB），包含 DNS、TCP 与 TLS 握手。").font(.caption).foregroundStyle(.secondary)
            } else {
                EmptyHint(text: "正在测量…")
            }
        }
    }
}
