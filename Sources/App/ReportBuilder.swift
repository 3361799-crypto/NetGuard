import Foundation

enum ReportBuilder {
    static func markdown(snapshot: DiagnosticsSnapshot, assessment: Assessment, killSwitchEnabled: Bool, now: Date = Date()) -> String {
        var lines = [
            "# NetGuard 网络诊断报告",
            "",
            "- 生成时间：\(now.formatted(date: .numeric, time: .standard))",
            "- 总体状态：**\(assessment.status.label)**（健康分 \(assessment.score)/100）",
            "- Kill Switch：\(killSwitchEnabled ? "已开启" : "未开启")",
            "- 系统：\(ProcessInfo.processInfo.operatingSystemVersionString)",
            "",
            "## 问题与建议",
        ]
        if snapshot.completedAt == nil {
            lines.append("检测尚未完成。")
        } else if assessment.issues.isEmpty {
            lines.append("未发现问题。")
        }
        for issue in assessment.issues {
            lines.append("- **[\(issue.severity.label)] \(issue.title)**：\(issue.detail)")
            lines.append("  - 建议：\(issue.advice)")
        }

        if let egress = snapshot.egress { lines += egressSection(egress) }
        if let dns = snapshot.dns { lines += dnsSection(dns, egress: snapshot.egress) }
        if let local = snapshot.local { lines += localSection(local) }
        if let webRTC = snapshot.webRTC {
            let verdict = Assessor.webRTCVerdict(webRTC, egress: snapshot.egress, physicalIPv6: snapshot.local?.physicalGlobalIPv6 ?? [])
            lines += ["", "## WebRTC", "- 结论：\(verdict.label)"]
            lines += webRTC.candidates.map { "- `\($0.kind.rawValue)` \($0.transport) \($0.address)" }
        }
        if let connectivity = snapshot.connectivity {
            lines += ["", "## 连通性", "| 服务 | HTTP | TTFB | 说明 |", "| --- | --- | --- | --- |"]
            lines += connectivity.endpoints.map { item in
                row([item.name, item.status.map(String.init) ?? "—", item.ttfbMs.map { "\($0) ms" } ?? "—", item.note])
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private static func egressSection(_ egress: EgressReport) -> [String] {
        var lines = ["", "## IP 出口", "| 路径 | IP | 位置 | ISP / ASN | 类型 |", "| --- | --- | --- | --- | --- |"]
        func add(_ name: String, _ path: PathEgress) {
            let geo = path.geo
            let types = geo?.types.map(\.rawValue).joined(separator: ", ")
            let network = [geo?.isp, geo?.asnText].compactMap { $0 }.joined(separator: " · ")
            lines.append(row([name, path.ip ?? "—", geo?.location ?? "—", network.isEmpty ? "—" : network, types ?? "—"]))
        }
        add("系统路由 / TUN", egress.system)
        if let proxy = egress.proxy { add("系统代理", proxy) }
        add("IPv6", egress.ipv6)
        lines += ["", "- IPv6 状态：\(egress.ipv6Status.label)"]
        if let risk = egress.risk {
            lines.append("- 风险评分：\(risk.score)/100（\(risk.level)）— \(risk.factors.joined(separator: "；"))")
        }
        return lines
    }

    private static func dnsSection(_ dns: DNSReport, egress: EgressReport?) -> [String] {
        var lines = ["", "## DNS / ECS", "- 结论：\(Assessor.dnsVerdict(dns, egress: egress).label)", "- Fake-IP：\(dns.fakeIP.label)"]
        lines += dns.nodes.map { "- \($0.role.rawValue)：\($0.value) — \($0.geo?.location ?? "未知位置") \($0.geo?.isp ?? "")" }
        return lines
    }

    private static func localSection(_ local: LocalDiagnostics) -> [String] {
        var lines = [
            "", "## 本地网络",
            "- IPv4 路由：\(local.ipv4Routes.label)",
            "- IPv6 路由：\(local.ipv6Routes.label)",
            "- 系统代理：\(local.proxy.summary)",
            "- 系统 DNS：\(local.dnsServers.map(\.address).joined(separator: "、"))",
        ]
        lines += (local.physical + local.tunnels).map {
            "- `\($0.name)` \($0.displayName)：\(($0.ipv4 + $0.ipv6).joined(separator: "、"))"
        }
        return lines
    }

    private static func row(_ cells: [String]) -> String {
        "| " + cells.map { $0.replacingOccurrences(of: "|", with: "\\|") }.joined(separator: " | ") + " |"
    }
}
