import AppKit
@preconcurrency import Citadel
import Foundation
import Network
import NIO
import NIOConcurrencyHelpers
@preconcurrency import NIOSSH
import Observation

enum TunnelError: LocalizedError {
    case portBusy(Int)
    case notConnected
    case bindFailed(String)

    var errorDescription: String? {
        switch self {
        case .portBusy(let port):
            "Порт 127.0.0.1:\(port) уже занят другой программой. Освободите его или выберите другой порт в настройках цепочки."
        case .notConnected:
            "Нет соединения с ingress"
        case .bindFailed(let detail):
            "Не удалось открыть локальный порт: \(detail)"
        }
    }
}

/// Low-level part of the tunnel: a SOCKS port on 127.0.0.1 whose every connection is forwarded over SSH
/// (`direct-tcpip`) to mihomo's SOCKS port on the ingress. Owns one event loop; the SSH connection is pinned to the
/// same loop so both channels of a pair can be glued together without hopping threads.
///
/// `@unchecked Sendable`: mutable state is guarded by `lock`; NIO objects are only touched on `loop`.
final class TunnelEngine: @unchecked Sendable {
    let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    private let lock = NIOLock()
    private var connection: SSHConnection?
    private var serverChannel: Channel?
    private var remotePort = 1080
    private var openConnections = 0
    /// Upper bound on simultaneous forwarded connections; extra ones are refused instead of exhausting the server.
    let maxConnections = 256

    deinit {
        try? group.syncShutdownGracefully()
    }

    var activeConnections: Int { lock.withLock { openConnections } }
    var isListening: Bool { lock.withLock { serverChannel != nil } }

    func setConnection(_ connection: SSHConnection?, remotePort: Int) {
        lock.withLock {
            self.connection = connection
            self.remotePort = remotePort
        }
    }

    /// Binds 127.0.0.1:`port`. Only loopback: any process of this user may use the tunnel, nobody else.
    func listen(port: Int) async throws {
        if isListening { return }
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.backlog, value: 128)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.autoRead, value: false)
            .childChannelOption(ChannelOptions.allowRemoteHalfClosure, value: true)
            .childChannelInitializer { [weak self] inbound in
                guard let self else { return inbound.close() }
                return self.accept(inbound)
            }
        do {
            let channel = try await bootstrap.bind(host: "127.0.0.1", port: port).get()
            lock.withLock { serverChannel = channel }
        } catch let error as IOError where error.errnoCode == EADDRINUSE {
            throw TunnelError.portBusy(port)
        } catch {
            throw TunnelError.bindFailed(describe(error))
        }
    }

    /// Closes the listening socket. Synchronous on purpose: a following `listen` must not race with it.
    func stopListening() {
        let channel = lock.withLock { () -> Channel? in
            let current = serverChannel
            serverChannel = nil
            return current
        }
        channel?.close(promise: nil)
    }

    private func accept(_ inbound: Channel) -> EventLoopFuture<Void> {
        let (connection, port, admitted) = lock.withLock { () -> (SSHConnection?, Int, Bool) in
            guard openConnections < maxConnections else { return (connection, remotePort, false) }
            openConnections += 1
            return (connection, remotePort, true)
        }
        guard admitted else { return inbound.close() }
        inbound.closeFuture.whenComplete { [weak self] _ in
            guard let self else { return }
            self.lock.withLock { self.openConnections -= 1 }
        }
        // Fail closed: while the SSH link is down, connections are refused rather than sent around the chain.
        guard let connection, connection.isConnected else { return inbound.close() }

        let originator = inbound.remoteAddress ?? (try? SocketAddress(ipAddress: "127.0.0.1", port: 0))
        guard let originator else { return inbound.close() }
        let target = SSHChannelType.DirectTCPIP(targetHost: "127.0.0.1", targetPort: port, originatorAddress: originator)

        return inbound.eventLoop.makeFutureWithTask {
            _ = try await connection.client.createDirectTCPIPChannel(using: target) { remote in
                // Runs on the SSH channel's loop when it is created. The glue needs both channels on one loop, which
                // holds because the SSH connection was opened on `group` (one thread) together with the listener.
                guard inbound.eventLoop.inEventLoop else {
                    return remote.eventLoop.makeFailedFuture(TunnelError.notConnected)
                }
                let (local, forwarded) = TunnelGlueHandler.matchedPair()
                do {
                    try remote.pipeline.syncOperations.addHandler(forwarded)
                    try inbound.pipeline.syncOperations.addHandler(local)
                } catch {
                    return remote.eventLoop.makeFailedFuture(error)
                }
                return remote.eventLoop.makeSucceededVoidFuture()
            }
        }.flatMapError { error -> EventLoopFuture<Void> in
            inbound.close().flatMapThrowing { _ -> Void in throw error }
        }.map { _ -> Void in
            // autoRead is off until the glue is in place; start reading now.
            inbound.read()
        }
    }
}

/// The chain tunnel as the app sees it: keeps the local SOCKS port for Surge open, holds a dedicated SSH connection
/// to the ingress, checks it every 15 s and reconnects after errors, sleep and network changes.
@MainActor
@Observable
final class TunnelService {
    enum State: Equatable {
        case stopped
        case connecting
        case up(latencyMS: Int)
        case reconnecting(String)
        case failed(String)

        var isRunning: Bool {
            switch self {
            case .stopped, .failed: false
            default: true
            }
        }

        var title: String {
            switch self {
            case .stopped: "Выключен"
            case .connecting: "Подключение…"
            case .up(let ms): "Работает · \(ms) мс"
            case .reconnecting: "Переподключение…"
            case .failed: "Ошибка"
            }
        }
    }

    private(set) var state: State = .stopped
    private(set) var activeConnections = 0
    private(set) var localPort = 1080
    private(set) var chainID: UUID?

    @ObservationIgnored private let pool: SSHConnectionPool
    @ObservationIgnored private let engine = TunnelEngine()
    @ObservationIgnored private var supervisor: Task<Void, Never>?
    @ObservationIgnored private var kicker = TunnelKicker()
    @ObservationIgnored private var pathMonitor: NWPathMonitor?
    @ObservationIgnored private var wakeObserver: NSObjectProtocol?
    @ObservationIgnored private var statsTimer: Timer?

    static let healthInterval: TimeInterval = 15

    init(pool: SSHConnectionPool) {
        self.pool = pool
    }

    /// Starts (or restarts) the tunnel to `ingress`; `remotePort` is mihomo's SOCKS port there.
    func start(chainID: UUID, ingress: ServerConfig, localPort: Int, remotePort: Int) {
        stop()
        self.chainID = chainID
        self.localPort = localPort
        state = .connecting

        let kicker = TunnelKicker()
        self.kicker = kicker
        observeSystemEvents()
        statsTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.activeConnections = self?.engine.activeConnections ?? 0 }
        }

        let engine = engine
        let pool = pool
        supervisor = Task { [weak self] in
            do {
                try await engine.listen(port: localPort)
            } catch {
                self?.state = .failed(describe(error))
                return
            }
            await Self.supervise(engine: engine, pool: pool, ingress: ingress, remotePort: remotePort, kicker: kicker) { @MainActor state in
                self?.state = state
            }
        }
    }

    func stop() {
        supervisor?.cancel()
        supervisor = nil
        let kicker = kicker
        Task { await kicker.kick() } // wake a sleeping supervisor so it sees the cancellation
        pathMonitor?.cancel()
        pathMonitor = nil
        if let wakeObserver { NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver) }
        wakeObserver = nil
        statsTimer?.invalidate()
        statsTimer = nil
        engine.setConnection(nil, remotePort: 0)
        engine.stopListening()
        state = .stopped
        activeConnections = 0
    }

    /// Check now instead of waiting for the next tick (after wake-up or a network change).
    func checkNow() {
        let kicker = kicker
        Task { await kicker.kick() }
    }

    private func observeSystemEvents() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.checkNow() }
        }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            Task { @MainActor in self?.checkNow() }
        }
        monitor.start(queue: DispatchQueue(label: "com.feerichnii.VPSManager.tunnel.path"))
        pathMonitor = monitor
    }

    /// Connect → serve → health-check loop. Returns only when cancelled.
    private nonisolated static func supervise(
        engine: TunnelEngine,
        pool: SSHConnectionPool,
        ingress: ServerConfig,
        remotePort: Int,
        kicker: TunnelKicker,
        report: @escaping @MainActor @Sendable (State) -> Void
    ) async {
        var backoff: TimeInterval = 1
        while !Task.isCancelled {
            let connection: SSHConnection
            do {
                connection = try await pool.dedicatedConnection(for: ingress, eventLoopGroup: engine.group)
            } catch {
                if Task.isCancelled { break }
                await report(.reconnecting(describe(error)))
                await kicker.wait(seconds: backoff)
                backoff = min(backoff * 2, 30)
                continue
            }
            if Task.isCancelled {
                await connection.close()
                break
            }
            engine.setConnection(connection, remotePort: remotePort)
            backoff = 1

            // Health loop on this connection.
            var failure: String?
            while !Task.isCancelled {
                let started = Date()
                do {
                    let result = try await connection.run("true", timeout: 10)
                    guard result.succeeded else {
                        failure = result.combinedOutput
                        break
                    }
                    await report(.up(latencyMS: Int(Date().timeIntervalSince(started) * 1000)))
                } catch {
                    failure = describe(error)
                    break
                }
                await kicker.wait(seconds: healthInterval)
                if !connection.isConnected {
                    failure = "соединение закрыто"
                    break
                }
            }
            engine.setConnection(nil, remotePort: remotePort)
            await connection.close()
            if Task.isCancelled { break }
            await report(.reconnecting(failure ?? "соединение потеряно"))
        }
    }
}

/// Lets the supervisor sleep between health checks and be woken early (wake from sleep, network change, stop).
actor TunnelKicker {
    private var waiter: (id: UUID, continuation: CheckedContinuation<Void, Never>)?
    private var pending = false

    func kick() {
        if let waiter {
            self.waiter = nil
            waiter.continuation.resume()
        } else {
            pending = true
        }
    }

    func wait(seconds: TimeInterval) async {
        if pending {
            pending = false
            return
        }
        let id = UUID()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            waiter = (id, continuation)
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(seconds))
                await self?.expire(id)
            }
        }
    }

    private func expire(_ id: UUID) {
        guard let waiter, waiter.id == id else { return }
        self.waiter = nil
        waiter.continuation.resume()
    }
}
