@preconcurrency import Citadel
import Foundation
import NIOCore

struct ExecResult: Sendable, Equatable {
    var stdout: String
    var stderr: String
    var exitCode: Int
    var duration: TimeInterval
    /// `true` if output exceeded the size cap and was cut.
    var truncated: Bool = false

    var succeeded: Bool { exitCode == 0 }
    /// stdout, then stderr, trimmed.
    var combinedOutput: String {
        [stdout, stderr].filter { !$0.isEmpty }.joined(separator: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

enum SSHAuth: Sendable {
    case password(String)
    case key(KeyMaterial)
    /// Key held by ssh-agent (identity blob) and the agent socket to ask for signatures.
    case agent(OpenSSHPublicInfo, socketPath: String)

    func factory(username: String) throws -> @Sendable () -> SSHAuthenticationMethod {
        switch self {
        case .password(let password):
            return { SSHAuthenticationMethod.passwordBased(username: username, password: password) }
        case .key(let material):
            return try material.makeAuthenticationFactory(username: username)
        case .agent(let identity, let socketPath):
            return try AgentAuthentication.method(username: username, identity: identity, socketPath: socketPath)
        }
    }
}

/// One established, authenticated SSH connection.
///
/// `@unchecked Sendable`: both stored properties are immutable. `SSHClient` (Citadel) is not declared `Sendable`,
/// but it is a thin handle over a NIO channel whose operations are thread-safe.
final class SSHConnection: @unchecked Sendable {
    let client: SSHClient
    /// Host key accepted during the handshake (`ssh-ed25519 AAAA...`).
    let acceptedHostKey: String?

    private init(client: SSHClient, acceptedHostKey: String?) {
        self.client = client
        self.acceptedHostKey = acceptedHostKey
    }

    var isConnected: Bool { client.isConnected }

    static func connect(
        host: String,
        port: Int,
        username: String,
        auth: SSHAuth,
        pinnedHostKey: String?,
        prompter: HostKeyPrompter?,
        connectTimeout: Int64 = 15,
        handshakeTimeout: TimeInterval = 30,
        compatibilityMode: Bool = false,
        knownHosts: KnownHostsLookup? = nil,
        eventLoopGroup: (any EventLoopGroup)? = nil
    ) async throws -> SSHConnection {
        // RSA user keys sign with SHA-1 `ssh-rsa`, which is only registered in compatibility mode.
        if !compatibilityMode, case .key(let material) = auth, (try? material.publicInfo.type) == "ssh-rsa" {
            throw SSHError.rsaRequiresCompatibilityMode
        }
        // The whole connect (TCP, key exchange, auth) gets one budget, but the time the user spends
        // reading the fingerprint prompt does not count against it.
        let clock = HandshakeClock(budget: handshakeTimeout)
        let timedPrompter: HostKeyPrompter? = prompter.map { ask in
            { @Sendable challenge in
                clock.pause()
                defer { clock.resume() }
                return await ask(challenge)
            }
        }
        let verifier = HostKeyVerifier(host: host, port: port, pinnedKeyLine: pinnedHostKey, prompter: timedPrompter, knownHosts: knownHosts)
        let factory: @Sendable () -> SSHAuthenticationMethod
        do {
            factory = try auth.factory(username: username)
        } catch {
            throw SSHError.keyUnavailable(describe(error))
        }

        var settings = SSHClientSettings(
            host: host,
            port: port,
            authenticationMethod: factory,
            hostKeyValidator: .custom(verifier)
        )
        // Default algorithms only (curve25519/ECDH, ed25519/ECDSA, AES-GCM, ChaCha20-Poly1305).
        // `.all` would add SHA-1 ssh-rsa, DH group14 and AES-CTR; those stay behind the per-server compatibility mode.
        // Note: public key algorithms are registered process-wide in NIOSSH and cannot be unregistered again.
        if compatibilityMode { settings.algorithms = .all }
        settings.connectTimeout = .seconds(connectTimeout)
        // The tunnel pins its SSH connection to the same event loop as its local listener,
        // so channels can be glued together without hopping threads.
        if let eventLoopGroup { settings.group = eventLoopGroup }

        let finalSettings = settings
        do {
            let client = try await clock.race { try await SSHClient.connect(to: finalSettings) } cleanup: { late in
                // The deadline already fired; do not leak a connection that finished afterwards.
                Task { try? await late.close() }
            }
            return SSHConnection(client: client, acceptedHostKey: verifier.acceptedKeyLine)
        } catch {
            // Prefer the precise host-key failure over NIO's generic error.
            throw verifier.failure ?? SSHError.map(error)
        }
    }

    /// Runs a command and collects stdout/stderr and the exit code. A non-zero exit code is not an error.
    func run(_ command: String, timeout: TimeInterval = 30, maxOutput: Int = 4_000_000) async throws -> ExecResult {
        try await withThrowingTaskGroup(of: ExecResult.self) { group in
            group.addTask { try await self.collect(command, maxOutput: maxOutput) }
            group.addTask {
                try await Task.sleep(for: .seconds(timeout))
                throw SSHError.timeout("команда не завершилась за \(Int(timeout)) с")
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw SSHError.connectionFailed("пустой результат")
            }
            return first
        }
    }

    private func collect(_ command: String, maxOutput: Int) async throws -> ExecResult {
        let start = Date()
        var out = Data()
        var err = Data()
        var truncated = false
        var exitCode = 0

        do {
            let stream = try await client.executeCommandStream(command)
            for try await chunk in stream {
                switch chunk {
                case .stdout(let buffer):
                    append(buffer, to: &out, total: out.count + err.count, max: maxOutput, truncated: &truncated)
                case .stderr(let buffer):
                    append(buffer, to: &err, total: out.count + err.count, max: maxOutput, truncated: &truncated)
                }
            }
        } catch let failed as SSHClient.CommandFailed {
            exitCode = failed.exitCode
        }

        return ExecResult(
            stdout: String(decoding: out, as: UTF8.self),
            stderr: String(decoding: err, as: UTF8.self),
            exitCode: exitCode,
            duration: Date().timeIntervalSince(start),
            truncated: truncated
        )
    }

    private func append(_ buffer: ByteBuffer, to data: inout Data, total: Int, max: Int, truncated: inout Bool) {
        let room = max - total
        guard room > 0 else {
            truncated = true
            return
        }
        let bytes = buffer.readableBytesView
        if bytes.count > room {
            data.append(contentsOf: bytes.prefix(room))
            truncated = true
        } else {
            data.append(contentsOf: bytes)
        }
    }

    func close() async {
        try? await client.close()
    }
}


/// A pausable deadline for the SSH handshake. Pausing is reference counted so several prompts may overlap.
final class HandshakeClock: @unchecked Sendable { // all mutable state is guarded by `lock`
    private let lock = NSLock()
    private var remaining: TimeInterval
    private var paused = 0
    private var lastTick = Date()

    init(budget: TimeInterval) { remaining = budget }

    func pause() {
        lock.lock(); defer { lock.unlock() }
        tick()
        paused += 1
    }

    func resume() {
        lock.lock(); defer { lock.unlock() }
        tick()
        paused = max(0, paused - 1)
    }

    /// Consumes elapsed time unless paused. Call with the lock held.
    private func tick() {
        let now = Date()
        if paused == 0 { remaining -= now.timeIntervalSince(lastTick) }
        lastTick = now
    }

    private func expired() -> Bool {
        lock.lock(); defer { lock.unlock() }
        tick()
        return remaining <= 0
    }

    private func sleepUntilExpired() async {
        while !expired() {
            if Task.isCancelled { return }
            try? await Task.sleep(for: .milliseconds(50))
        }
    }

    /// Runs `operation`; fails with `SSHError.timeout` if the budget runs out first.
    /// `cleanup` receives the result if the operation completes after the deadline has already fired.
    func race<T: Sendable>(
        _ operation: @escaping @Sendable () async throws -> T,
        cleanup: @escaping @Sendable (T) -> Void
    ) async throws -> T {
        let gate = RaceGate()
        return try await withCheckedThrowingContinuation { continuation in
            let work = Task {
                do {
                    let value = try await operation()
                    if gate.claim() { continuation.resume(returning: value) } else { cleanup(value) }
                } catch {
                    if gate.claim() { continuation.resume(throwing: error) }
                }
            }
            Task {
                await self.sleepUntilExpired()
                if gate.claim() {
                    work.cancel()
                    continuation.resume(throwing: SSHError.timeout("подключение не завершилось вовремя"))
                }
            }
        }
    }
}

/// First caller wins; used so a continuation is resumed exactly once.
private final class RaceGate: @unchecked Sendable { // guarded by `lock`
    private let lock = NSLock()
    private var taken = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if taken { return false }
        taken = true
        return true
    }
}
