import Foundation

enum ConnectivityService {
    private struct Endpoint: Sendable {
        let name: String
        let url: String
        /// 未携带凭据时的预期状态码，同样代表服务可用。
        var expected: Set<Int> = []
        /// 该服务在受限地区返回 403。
        var regionLocked = false
    }

    private static let traceURL = "https://1.1.1.1/cdn-cgi/trace"

    private static let endpoints = [
        Endpoint(name: "Cloudflare", url: traceURL),
        Endpoint(name: "Google", url: "https://www.google.com/generate_204"),
        Endpoint(name: "GitHub", url: "https://github.com/robots.txt"),
        Endpoint(name: "OpenAI API", url: "https://api.openai.com/v1/models", expected: [401], regionLocked: true),
        Endpoint(name: "Claude", url: "https://api.anthropic.com/v1/models", expected: [401], regionLocked: true),
        Endpoint(name: "百度（国内基准）", url: "https://www.baidu.com/favicon.ico"),
    ]

    /// 走与浏览器一致的路径：TUN 已接管时直接测，仅有系统代理时经代理测。
    static func measure(local: LocalDiagnostics) async -> ConnectivityReport {
        let proxy = local.ipv4Routes.usesTunnel ? nil : local.proxy.curlProxy
        let results = await withTaskGroup(of: (Int, EndpointResult, String?).self) { group in
            for (index, endpoint) in endpoints.enumerated() {
                group.addTask {
                    let isTrace = endpoint.url == traceURL
                    let response = await CurlClient.get(endpoint.url, proxy: proxy, discardBody: !isTrace)
                    let colo = isTrace ? CloudflareTrace.parse(response.body)["colo"] : nil
                    return (index, evaluate(endpoint, response, colo: colo), colo)
                }
            }
            var collected: [(Int, EndpointResult, String?)] = []
            for await item in group { collected.append(item) }
            return collected.sorted { $0.0 < $1.0 }
        }
        return ConnectivityReport(
            endpoints: results.map(\.1),
            colo: results.compactMap(\.2).first,
            viaProxy: proxy != nil
        )
    }

    private static func evaluate(_ endpoint: Endpoint, _ response: CurlResponse, colo: String?) -> EndpointResult {
        let host = URL(string: endpoint.url)?.host ?? endpoint.url
        guard response.status > 0 else {
            return EndpointResult(name: endpoint.name, host: host, status: nil, ttfbMs: nil,
                                  note: response.error ?? "无响应", severity: .critical)
        }
        let note: String
        let severity: Severity
        switch response.status {
        case 200..<400:
            note = colo.map { "边缘节点 \($0)" } ?? "正常"
            severity = .ok
        case let code where endpoint.expected.contains(code):
            note = "可访问（未登录，符合预期）"
            severity = .ok
        case 403 where endpoint.regionLocked:
            note = "被拒绝：出口地区或 IP 可能受限"
            severity = .warning
        case 429:
            note = "触发限流"
            severity = .warning
        default:
            note = "可连接，但返回异常状态"
            severity = .warning
        }
        return EndpointResult(name: endpoint.name, host: host, status: response.status,
                              ttfbMs: response.ttfbMs, note: note, severity: severity)
    }
}
