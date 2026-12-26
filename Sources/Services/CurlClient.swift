import Foundation

struct CurlResponse: Sendable {
    let status: Int
    let body: String
    let ttfbMs: Int?
    let error: String?

    var ok: Bool { error == nil && (200..<300).contains(status) }

    var json: [String: Any]? {
        guard ok, let data = body.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
}

/// 探测必须精确控制地址族与代理路径，`URLSession` 会自动套用系统代理，所以这里使用系统自带的 curl。
enum CurlClient {
    enum Family: String, Sendable { case v4 = "-4", v6 = "-6" }

    private static let marker = "\n@@netguard@@"

    static func get(
        _ url: String,
        family: Family = .v4,
        proxy: String? = nil,
        discardBody: Bool = false,
        timeout: TimeInterval = 7
    ) async -> CurlResponse {
        // -q 必须是第一个参数：忽略 ~/.curlrc，否则用户在其中配置的代理会污染直连结果。
        var arguments = [
            "-q", family.rawValue, "-sS", "--proto", "=http,https",
            "--connect-timeout", "4", "--max-time", String(format: "%.0f", timeout),
            "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "-w", marker + "%{http_code} %{time_starttransfer}",
        ]
        if let proxy {
            arguments += ["-x", proxy, "--noproxy", ""]
        } else {
            arguments += ["--noproxy", "*"]
        }
        if discardBody { arguments += ["-o", "/dev/null"] }
        arguments.append(url)

        let result = await ShellRunner.run("/usr/bin/curl", arguments, timeout: timeout + 2)
        guard let split = result.stdout.range(of: marker, options: .backwards) else {
            return CurlResponse(status: 0, body: "", ttfbMs: nil, error: describe(result))
        }
        let metrics = result.stdout[split.upperBound...].split(separator: " ")
        let status = metrics.first.flatMap { Int($0) } ?? 0
        let ttfb = metrics.dropFirst().first.flatMap { Double($0) }.map { Int(($0 * 1000).rounded()) }
        return CurlResponse(
            status: status,
            body: String(result.stdout[..<split.lowerBound]),
            ttfbMs: status > 0 ? ttfb : nil,
            error: result.ok ? nil : describe(result)
        )
    }

    private static func describe(_ result: ShellResult) -> String {
        switch result.outcome {
        case .timedOut: return "超时"
        case .cancelled: return "已取消"
        case .launchFailed: return "无法启动 curl"
        case .exited: break
        }
        switch result.exitCode {
        case 5: return "无法解析代理地址"
        case 6: return "域名无法解析"
        case 7: return "连接被拒绝或无路由"
        case 28: return "超时"
        case 35, 60: return "TLS 握手失败"
        case 56, 97: return "代理连接失败"
        default: return "curl 错误 \(result.exitCode)"
        }
    }
}
