import Foundation
import Darwin

struct ShellResult: Sendable {
    enum Outcome: Sendable, Equatable {
        case exited
        case timedOut
        case cancelled
        case launchFailed
    }

    let outcome: Outcome
    let exitCode: Int32
    let stdout: String
    let stderr: String

    var ok: Bool { outcome == .exited && exitCode == 0 }
}

/// 非阻塞子进程执行器。
///
/// 每个任务只占用一个串行队列：管道由 `DispatchSource` 驱动读取，没有线程会阻塞在 `read()` 或 `waitUntilExit()` 上。
enum ShellRunner {
    static func run(
        _ executable: String,
        _ arguments: [String] = [],
        timeout: TimeInterval = 10,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) async -> ShellResult {
        let job = ShellJob(
            executable: executable,
            arguments: arguments,
            timeout: timeout,
            environment: sanitizedEnvironment(environment)
        )
        return await withTaskCancellationHandler {
            await withCheckedContinuation { job.start($0) }
        } onCancel: {
            job.cancel()
        }
    }

    /// 去掉所有 `*_proxy` 变量（不区分大小写，含 `NO_PROXY`），避免直连/TUN 探测悄悄继承终端代理。
    static func sanitizedEnvironment(_ base: [String: String]) -> [String: String] {
        base.filter { !$0.key.lowercased().hasSuffix("_proxy") }
    }
}

/// 所有可变状态只在 `queue` 上访问。
private final class ShellJob: @unchecked Sendable {
    private static let escalationStep: TimeInterval = 1
    private static let maxCapturedBytes = 8 * 1024 * 1024
    private static let readChunk = 64 * 1024
    /// 单次事件最多读取的块数。必须有上限，否则持续输出的子进程会独占串行队列，让超时定时器无法触发。
    private static let maxReadsPerEvent = 16

    private enum Stream { case out, err }

    private let queue = DispatchQueue(label: "app.netguard.shell-job")
    private let process = Process()
    private let timeout: TimeInterval

    private var continuation: CheckedContinuation<ShellResult, Never>?
    private var sources: [DispatchSourceRead] = []
    private var timers: [DispatchWorkItem] = []
    private var outData = Data()
    private var errData = Data()
    private var openStreams = 0
    private var exitCode: Int32?
    private var abortOutcome: ShellResult.Outcome?
    private var cancelRequested = false
    private var launched = false
    private var finished = false

    init(executable: String, arguments: [String], timeout: TimeInterval, environment: [String: String]) {
        self.timeout = timeout
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
    }

    func start(_ continuation: CheckedContinuation<ShellResult, Never>) {
        queue.async { self.launch(continuation) }
    }

    func cancel() {
        queue.async {
            self.cancelRequested = true
            if self.launched { self.beginEscalation(.cancelled) }
        }
    }

    // MARK: - Launch

    private func launch(_ continuation: CheckedContinuation<ShellResult, Never>) {
        self.continuation = continuation
        guard !cancelRequested else { return finish(.cancelled) }

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        guard attachReader(to: outPipe, stream: .out), attachReader(to: errPipe, stream: .err) else {
            return finish(.launchFailed, message: "无法创建管道：\(String(cString: strerror(errno)))")
        }

        process.terminationHandler = { finishedProcess in
            let status = finishedProcess.terminationStatus
            self.queue.async { self.processDidExit(status) }
        }

        do {
            try process.run()
        } catch {
            process.terminationHandler = nil
            return finish(.launchFailed, message: error.localizedDescription)
        }
        launched = true

        // 读取使用 dup 出来的描述符；父进程必须放开写端，否则永远等不到 EOF。
        try? outPipe.fileHandleForReading.close()
        try? errPipe.fileHandleForReading.close()
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()

        schedule(after: timeout) { $0.beginEscalation(.timedOut) }
    }

    private func attachReader(to pipe: Pipe, stream: Stream) -> Bool {
        let fd = dup(pipe.fileHandleForReading.fileDescriptor)
        guard fd >= 0 else { return false }
        _ = fcntl(fd, F_SETFD, fcntl(fd, F_GETFD) | FD_CLOEXEC)
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self, weak source] in
            guard let self, let source else { return }
            self.drain(fd, stream: stream, source: source)
        }
        source.setCancelHandler {
            close(fd)
            self.streamDidClose()
        }
        openStreams += 1
        sources.append(source)
        source.resume()
        return true
    }

    // MARK: - Reading

    private func drain(_ fd: Int32, stream: Stream, source: DispatchSourceRead) {
        var buffer = [UInt8](repeating: 0, count: Self.readChunk)
        for _ in 0..<Self.maxReadsPerEvent {
            let count = read(fd, &buffer, buffer.count)
            if count > 0 {
                append(buffer[0..<count], to: stream)
            } else if count == 0 {
                source.cancel()
                return
            } else if errno == EINTR {
                continue
            } else {
                if errno != EAGAIN && errno != EWOULDBLOCK { source.cancel() }
                return
            }
        }
    }

    /// 超出上限后继续读取但丢弃，防止子进程因管道写满而卡住。
    private func append(_ bytes: ArraySlice<UInt8>, to stream: Stream) {
        switch stream {
        case .out:
            outData.append(contentsOf: bytes.prefix(max(0, Self.maxCapturedBytes - outData.count)))
        case .err:
            errData.append(contentsOf: bytes.prefix(max(0, Self.maxCapturedBytes - errData.count)))
        }
    }

    private func streamDidClose() {
        openStreams -= 1
        completeIfDone()
    }

    // MARK: - Exit & escalation

    private func processDidExit(_ status: Int32) {
        exitCode = status
        completeIfDone()
        // 主进程已退出，但孙进程可能仍握着管道写端：只再等一小段时间。
        if !finished {
            schedule(after: Self.escalationStep) { $0.finish($0.abortOutcome ?? .exited) }
        }
    }

    private func completeIfDone() {
        guard exitCode != nil, openStreams == 0 else { return }
        finish(abortOutcome ?? .exited)
    }

    /// SIGTERM → 1 秒后 SIGKILL → 再 1 秒后无条件恢复 continuation。
    private func beginEscalation(_ outcome: ShellResult.Outcome) {
        guard !finished, abortOutcome == nil, exitCode == nil else { return }
        abortOutcome = outcome
        if process.isRunning { process.terminate() }
        schedule(after: Self.escalationStep) { job in
            if job.exitCode == nil, job.process.isRunning {
                kill(job.process.processIdentifier, SIGKILL)
            }
            job.schedule(after: Self.escalationStep) { $0.finish(outcome) }
        }
    }

    private func schedule(after delay: TimeInterval, _ body: @escaping (ShellJob) -> Void) {
        let item = DispatchWorkItem { [weak self] in
            guard let self, !self.finished else { return }
            body(self)
        }
        timers.append(item)
        queue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func finish(_ outcome: ShellResult.Outcome, message: String? = nil) {
        guard !finished else { return }
        finished = true
        timers.forEach { $0.cancel() }
        timers.removeAll()
        sources.forEach { $0.cancel() }
        sources.removeAll()

        let result = ShellResult(
            outcome: outcome,
            exitCode: exitCode ?? -1,
            stdout: String(decoding: outData, as: UTF8.self),
            stderr: message ?? String(decoding: errData, as: UTF8.self)
        )
        continuation?.resume(returning: result)
        continuation = nil
    }
}
