import Foundation
import WebKit

/// 在不可见、不落盘的 WKWebView 中运行真实的 `RTCPeerConnection`，收集浏览器会暴露给网页的 ICE 候选地址。
@MainActor
final class WebRTCProbeService: NSObject {
    static let shared = WebRTCProbeService()

    static let onlineTests: [(title: String, url: URL)] = [
        ("ipleak.net", URL(string: "https://ipleak.net")!),
        ("BrowserLeaks", URL(string: "https://browserleaks.com/webrtc")!),
        ("ipcheck.ing", URL(string: "https://ipcheck.ing")!),
    ]

    private static let handlerName = "netguard"
    private static let gatherTimeoutMs = 7000

    private var webView: WKWebView?
    private var candidates: [ICECandidate] = []
    private var waiters: [CheckedContinuation<WebRTCReport, Never>] = []
    private var watchdog: Task<Void, Never>?

    /// 并发调用会共享同一次探测。
    func gather() async -> WebRTCReport {
        await withCheckedContinuation { continuation in
            waiters.append(continuation)
            if waiters.count == 1 { start() }
        }
    }

    private func start() {
        candidates = []
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.userContentController.add(self, name: Self.handlerName)

        let view = WKWebView(frame: CGRect(x: 0, y: 0, width: 16, height: 16), configuration: configuration)
        view.navigationDelegate = self
        webView = view
        // RTCPeerConnection 需要安全上下文，因此给内联页面指定 https 源；不会真的访问该地址。
        view.loadHTMLString(Self.page, baseURL: URL(string: "https://localhost/"))

        // 网页进程崩溃或脚本没有回调时的兜底。
        watchdog = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(Self.gatherTimeoutMs + 4000) * 1_000_000)
            guard !Task.isCancelled else { return }
            self?.finish(.timedOut)
        }
    }

    private func finish(_ completion: WebRTCReport.Completion) {
        guard let view = webView else { return }
        webView = nil
        watchdog?.cancel()
        watchdog = nil
        view.stopLoading()
        view.navigationDelegate = nil
        // userContentController 强引用 handler，不移除会泄漏整个网页进程。
        view.configuration.userContentController.removeScriptMessageHandler(forName: Self.handlerName)

        let report = WebRTCReport(completion: completion, candidates: candidates)
        let pending = waiters
        waiters = []
        pending.forEach { $0.resume(returning: report) }
    }

    private static let page = """
    <!doctype html><meta charset="utf-8"><script>
    (async () => {
      const post = (type, value) => window.webkit.messageHandlers.\(handlerName).postMessage({ type, value: value || "" });
      if (!window.RTCPeerConnection) { post("unsupported"); return; }
      let pc, done = false;
      const finish = (type, value) => {
        if (done) return;
        done = true;
        try { pc && pc.close(); } catch (_) {}
        post(type, value);
      };
      try {
        pc = new RTCPeerConnection({ iceServers: [
          { urls: "stun:stun.l.google.com:19302" },
          { urls: "stun:stun.cloudflare.com:3478" }
        ] });
        pc.onicecandidate = (event) => {
          if (event.candidate && event.candidate.candidate) post("candidate", event.candidate.candidate);
          else if (!event.candidate) finish("complete");
        };
        pc.createDataChannel("probe");
        await pc.setLocalDescription(await pc.createOffer());
        setTimeout(() => finish("timeout"), \(gatherTimeoutMs));
      } catch (error) {
        finish("error", String(error));
      }
    })();
    </script>
    """
}

extension WebRTCProbeService: WKScriptMessageHandler {
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.webView === webView, let body = message.body as? [String: String], let type = body["type"] else { return }
        let value = body["value"] ?? ""
        switch type {
        case "candidate":
            if let candidate = ICECandidate(sdp: value), !candidates.contains(candidate) { candidates.append(candidate) }
        case "complete": finish(.complete)
        case "timeout": finish(.timedOut)
        case "unsupported": finish(.unsupported)
        case "error": finish(.failed(value))
        default: break
        }
    }
}

extension WebRTCProbeService: WKNavigationDelegate {
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        finish(.failed(error.localizedDescription))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        finish(.failed(error.localizedDescription))
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        finish(.failed("网页进程意外终止"))
    }
}
