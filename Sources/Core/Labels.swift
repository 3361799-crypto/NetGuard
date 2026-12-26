import Foundation

/// 界面与报告共用的中文描述。
extension Severity {
    var label: String {
        switch self {
        case .ok: return "正常"
        case .info: return "提示"
        case .warning: return "警告"
        case .critical: return "严重"
        }
    }
}

extension RouteCapture {
    var label: String {
        switch self {
        case .captured(let tunnel): return "已由隧道接管（\(tunnel.joined(separator: "、"))）"
        case .partial(let tunnel, let physical):
            return "部分接管：隧道 \(tunnel.joined(separator: "、"))，直出 \(physical.joined(separator: "、"))"
        case .bypass(let physical): return "从物理网卡直出（\(physical.joined(separator: "、"))）"
        case .none: return "无可用路由"
        }
    }
}

extension DNSReport.FakeIP {
    var label: String {
        switch self {
        case .active(let ip): return "已启用（返回 \(ip)）"
        case .inactive: return "未启用"
        case .unknown: return "未知（解析失败）"
        }
    }
}

extension DNSVerdict {
    var label: String {
        switch self {
        case .unknown: return "未能验证"
        case .overseas: return "境外解析，未发现泄露"
        case .domesticExpected: return "国内解析（与国内出口一致）"
        case .domesticInconclusive(let reason): return "需留意：\(reason)"
        case .leak(let reason): return "泄露：\(reason)"
        }
    }
    var short: String {
        switch self {
        case .unknown: return "未验证"
        case .overseas: return "境外解析"
        case .domesticExpected: return "国内解析"
        case .domesticInconclusive: return "国内上游"
        case .leak: return "泄露"
        }
    }
    var severity: Severity {
        switch self {
        case .overseas: return .ok
        case .unknown, .domesticExpected: return .info
        case .domesticInconclusive: return .warning
        case .leak: return .critical
        }
    }
}

extension WebRTCVerdict {
    var label: String {
        switch self {
        case .unknown(let reason): return "未能验证：\(reason)"
        case .noPublicAddress: return "未暴露公网地址"
        case .matchesEgress: return "与代理出口一致"
        case .mismatch(let reason): return "需留意：\(reason)"
        case .leak(let reason): return "泄露：\(reason)"
        }
    }
    var short: String {
        switch self {
        case .unknown: return "未验证"
        case .noPublicAddress: return "未暴露"
        case .matchesEgress: return "与出口一致"
        case .mismatch: return "出口不同"
        case .leak: return "泄露"
        }
    }
    var severity: Severity {
        switch self {
        case .noPublicAddress, .matchesEgress: return .ok
        case .unknown: return .info
        case .mismatch: return .warning
        case .leak: return .critical
        }
    }
}

extension IPv6Status {
    var severity: Severity {
        switch self {
        case .unavailable, .proxied: return .ok
        case .directLeak: return .critical
        }
    }
}

enum Flag {
    /// 由两位国家代码生成国旗 emoji；未知时返回地球。
    static func emoji(_ code: String?) -> String {
        guard let code = code?.uppercased(), code.count == 2 else { return "🌐" }
        let scalars = code.unicodeScalars.compactMap { scalar -> Unicode.Scalar? in
            guard ("A"..."Z").contains(scalar) else { return nil }
            return Unicode.Scalar(0x1F1E6 + scalar.value - 65)
        }
        guard scalars.count == 2 else { return "🌐" }
        return String(String.UnicodeScalarView(scalars))
    }
}
