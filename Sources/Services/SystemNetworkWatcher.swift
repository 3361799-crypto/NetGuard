import Foundation
import Network
import SystemConfiguration

/// 同时监听 `NWPathMonitor` 与 `SCDynamicStore`。
///
/// 前者能感知链路切换，但代理开关、DNS 变更往往不会触发它；后者覆盖这些配置项。两路事件合并防抖后回调一次。
final class SystemNetworkWatcher: @unchecked Sendable {
    private static let watchedKeys = ["Proxies", "DNS", "IPv4", "IPv6"].map { "State:/Network/Global/\($0)" }

    /// SCDynamicStore 只保存裸指针；用独立的盒子承载弱引用，配合 retain/release 回调，监听器释放后回调也不会访问野指针。
    private final class ContextBox {
        weak var watcher: SystemNetworkWatcher?
        init(_ watcher: SystemNetworkWatcher) { self.watcher = watcher }
    }

    private let queue = DispatchQueue(label: "app.netguard.watcher")
    private let debounce: TimeInterval
    private let onChange: @Sendable () -> Void
    private var monitor: NWPathMonitor?
    private var store: SCDynamicStore?
    private var pending: DispatchWorkItem?
    private var lastPath: NWPath?

    init(debounce: TimeInterval = 1.5, onChange: @escaping @Sendable () -> Void) {
        self.debounce = debounce
        self.onChange = onChange
    }

    deinit {
        monitor?.cancel()
        if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
    }

    func start() {
        queue.async {
            guard self.monitor == nil else { return }
            self.startPathMonitor()
            self.startDynamicStore()
        }
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let previous = self.lastPath
            self.lastPath = path
            // 启动时必然回调一次当前状态；系统偶尔也会重复上报相同路径。两者都不是变化。
            if let previous, previous != path { self.schedule() }
        }
        monitor.start(queue: queue)
        self.monitor = monitor
    }

    private func startDynamicStore() {
        let box = ContextBox(self)
        // info 以 +0 传入：SCDynamicStoreCreate 会调用 retain 取得自己的引用，并在销毁时调用 release。
        let store: SCDynamicStore? = withExtendedLifetime(box) {
            var context = SCDynamicStoreContext(
                version: 0,
                info: Unmanaged.passUnretained(box).toOpaque(),
                retain: { UnsafeRawPointer(Unmanaged<ContextBox>.fromOpaque($0).retain().toOpaque()) },
                release: { Unmanaged<ContextBox>.fromOpaque($0).release() },
                copyDescription: nil
            )
            return SCDynamicStoreCreate(nil, "NetGuard" as CFString, { _, _, info in
                guard let info else { return }
                Unmanaged<ContextBox>.fromOpaque(info).takeUnretainedValue().watcher?.schedule()
            }, &context)
        }
        guard let store else { return }
        SCDynamicStoreSetNotificationKeys(store, Self.watchedKeys as CFArray, nil)
        SCDynamicStoreSetDispatchQueue(store, queue)
        self.store = store
    }

    /// 只在 `queue` 上调用。
    private func schedule() {
        pending?.cancel()
        let item = DispatchWorkItem { [weak self] in self?.onChange() }
        pending = item
        queue.asyncAfter(deadline: .now() + debounce, execute: item)
    }
}
