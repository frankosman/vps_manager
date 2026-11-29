import Citadel
import Foundation
import NIOCore

/// Keeps one reusable SSH connection per server and reconnects when it goes stale.
actor SSHConnectionPool {
    typealias KeyProvider = @Sendable (UUID) throws -> KeyMaterial
    typealias HostKeyLearned = @Sendable (UUID, String) async -> Void

    private struct Pending {
        /// Identity of this attempt: a later attempt for the same server must not be removed by an older one.
        let token = UUID()
        let task: Task<SSHConnection, Error>
        let interactive: Bool
    }

    private let keyProvider: KeyProvider
    private let prompter: HostKeyPrompter?
    private let onHostKeyLearned: HostKeyLearned?
    /// Lookup in the system's `~/.ssh/known_hosts`; nil in tests and demo mode.
    private let knownHosts: KnownHostsLookup?

    private var connections: [UUID: SSHConnection] = [:]
    private var pending: [UUID: Pending] = [:]
    /// Bumped by `forget`: results of attempts started before it (old key, old host key) are discarded.
    private var generation: [UUID: Int] = [:]
    private let agentSocket: @Sendable () -> String?
    /// Host keys accepted at runtime that may not yet be reflected in the (stale) `ServerConfig` snapshots.
    private var learnedHostKeys: [UUID: String] = [:]
    /// Fingerprints the user refused (or ignored). No reconnect attempts until `clearHostKeyRejection`.
    private var rejectedHostKeys: [UUID: String] = [:]

    init(
        keyProvider: @escaping KeyProvider,
        prompter: HostKeyPrompter? = nil,
        onHostKeyLearned: HostKeyLearned? = nil,
        knownHosts: KnownHostsLookup? = nil,
        agentSocket: @escaping @Sendable () -> String? = { SSHAgentClient.defaultSocketPath() }
    ) {
        self.agentSocket = agentSocket
        self.knownHosts = knownHosts
        self.keyProvider = keyProvider
        self.prompter = prompter
        self.onHostKeyLearned = onHostKeyLearned
    }

    /// - Parameter interactive: `false` for background work such as monitoring: the user is never asked to
    ///   confirm a host key, the attempt just fails with `hostKeyUnverifiable`.
    func connection(for server: ServerConfig, interactive: Bool = true) async throws -> SSHConnection {
        if let existing = connections[server.id] {
            if existing.isConnected { return existing }
            connections[server.id] = nil
        }
        if rejectedHostKeys[server.id] != nil { throw SSHError.hostKeyRejectedEarlier }

        let gen = generation[server.id, default: 0]

        if let inFlight = pending[server.id] {
            if inFlight.interactive || !interactive {
                return try await finish(inFlight.task, for: server.id, generation: gen)
            }
            // A background attempt cannot ask the user and fails fast; once it is out of the way, ask properly.
            _ = try? await inFlight.task.value
            return try await connection(for: server, interactive: interactive)
        }

        let attempt = Pending(
            task: Task { try await self.establish(server, interactive: interactive, generation: gen) },
            interactive: interactive
        )
        pending[server.id] = attempt
        defer {
            if pending[server.id]?.token == attempt.token { pending[server.id] = nil }
        }
        return try await finish(attempt.task, for: server.id, generation: gen)
    }

    /// Waits for an attempt and caches its connection, unless `forget` happened in the meantime.
    private func finish(_ task: Task<SSHConnection, Error>, for id: UUID, generation gen: Int) async throws -> SSHConnection {
        let connection = try await task.value
        guard generation[id, default: 0] == gen else {
            await connection.close()
            throw CancellationError()
        }
        if let existing = connections[id], existing !== connection, existing.isConnected {
            await connection.close() // another waiter cached its connection first
            return existing
        }
        connections[id] = connection
        return connection
    }

    /// Runs a command on the server, transparently reconnecting once if the cached connection was stale.
    func run(
        _ command: String,
        on server: ServerConfig,
        timeout: TimeInterval = 30,
        interactive: Bool = true
    ) async throws -> ExecResult {
        var attempt = 0
        while true {
            let connection = try await connection(for: server, interactive: interactive)
            do {
                return try await connection.run(command, timeout: timeout)
            } catch {
                attempt += 1
                if attempt < 2, Self.isStale(error, connection: connection) {
                    drop(server.id, ifSameAs: connection)
                    continue
                }
                if !connection.isConnected { drop(server.id, ifSameAs: connection) }
                throw SSHError.map(error)
            }
        }
    }

    /// Opens a separate, throw-away connection (never cached, never asks the user) and runs a trivial command.
    /// Used to prove that key login works after a risky change while the regular connection is still open.
    func probe(_ server: ServerConfig, timeout: TimeInterval = 20) async throws -> Bool {
        let auth = try await authentication(for: server)
        let connection = try await SSHConnection.connect(
            host: server.host,
            port: server.port,
            username: server.username,
            auth: auth,
            pinnedHostKey: learnedHostKeys[server.id] ?? server.hostKey,
            prompter: nil,
            compatibilityMode: server.compatibilityMode,
            knownHosts: knownHosts
        )
        let check: ExecResult
        do {
            check = try await connection.run("echo vpsmanager-ok", timeout: timeout)
        } catch {
            await connection.close()
            throw error
        }
        await connection.close()
        return check.stdout.contains("vpsmanager-ok")
    }

    /// A separate, never-cached connection for long-lived work such as the chain tunnel: `forget` (key rotation,
    /// host key reset) must not tear it down mid-use, and it must not share a channel budget with monitoring.
    /// Never asks the user: the host key must already be confirmed.
    func dedicatedConnection(for server: ServerConfig, eventLoopGroup: (any EventLoopGroup)? = nil) async throws -> SSHConnection {
        let pinned = learnedHostKeys[server.id] ?? server.hostKey
        guard pinned != nil else { throw SSHError.hostKeyUnverifiable }
        let auth = try await authentication(for: server)
        return try await SSHConnection.connect(
            host: server.host,
            port: server.port,
            username: server.username,
            auth: auth,
            pinnedHostKey: pinned,
            prompter: nil,
            compatibilityMode: server.compatibilityMode,
            knownHosts: knownHosts,
            eventLoopGroup: eventLoopGroup
        )
    }

    /// Host key accepted at runtime for a server (before it is reflected in `ServerConfig` snapshots).
    func learnedHostKey(for serverID: UUID) -> String? { learnedHostKeys[serverID] }

    func isHostKeyRejected(_ serverID: UUID) -> Bool { rejectedHostKeys[serverID] != nil }

    /// Lets the next connection attempt ask the user again.
    func clearHostKeyRejection(_ serverID: UUID) { rejectedHostKeys[serverID] = nil }

    /// Forgets cached connection, learned host key and any remembered refusal (e.g. after "reset host key",
    /// key rotation or deleting the server). In-flight attempts are cancelled and their results discarded.
    func forget(_ serverID: UUID) async {
        generation[serverID, default: 0] += 1
        learnedHostKeys[serverID] = nil
        rejectedHostKeys[serverID] = nil
        pending[serverID]?.task.cancel()
        pending[serverID] = nil
        if let connection = connections.removeValue(forKey: serverID) {
            await connection.close()
        }
    }

    func disconnectAll() async {
        for attempt in pending.values { attempt.task.cancel() }
        pending.removeAll()
        for id in connections.keys { generation[id, default: 0] += 1 }
        let all = connections.values
        connections.removeAll()
        for connection in all { await connection.close() }
    }

    // MARK: - Private

    private func establish(_ server: ServerConfig, interactive: Bool, generation gen: Int) async throws -> SSHConnection {
        let auth = try await authentication(for: server)

        let pinned = learnedHostKeys[server.id] ?? server.hostKey
        let serverID = server.id
        let askUser: HostKeyPrompter? = interactive ? prompter.map { prompter in
            { [weak self] challenge in
                let accepted = await prompter(challenge)
                if !accepted { await self?.rememberRejection(serverID, fingerprint: challenge.fingerprint, generation: gen) }
                return accepted
            }
        } : nil

        let connection = try await SSHConnection.connect(
            host: server.host,
            port: server.port,
            username: server.username,
            auth: auth,
            pinnedHostKey: pinned,
            prompter: askUser,
            compatibilityMode: server.compatibilityMode,
            knownHosts: knownHosts
        )
        if pinned == nil, let accepted = connection.acceptedHostKey, generation[server.id, default: 0] == gen {
            learnedHostKeys[server.id] = accepted
            await onHostKeyLearned?(server.id, accepted)
        }
        return connection
    }

    /// Chooses how to log in: through ssh-agent when the server is switched to it, otherwise with the app's own key.
    private func authentication(for server: ServerConfig) async throws -> SSHAuth {
        if let fingerprint = server.agentKeyFingerprint {
            let provider = agentSocket
            let identities: [AgentIdentity]
            let socket: String
            do {
                (socket, identities) = try await Task.detached {
                    guard let socket = provider() else { throw SSHAgentError.noSocket }
                    return (socket, try SSHAgentClient.listIdentities(socketPath: socket))
                }.value
            } catch {
                throw SSHError.agentUnavailable(describe(error))
            }
            guard let identity = identities.first(where: { $0.fingerprint == fingerprint }) else {
                throw SSHError.agentKeyMissing
            }
            return .agent(identity.info, socketPath: socket)
        }
        guard let keyID = server.keyID else { throw SSHError.noKeyConfigured }
        do {
            return .key(try keyProvider(keyID))
        } catch {
            throw SSHError.keyUnavailable(describe(error))
        }
    }

    private func rememberRejection(_ id: UUID, fingerprint: String, generation gen: Int) {
        guard generation[id, default: 0] == gen else { return }
        rejectedHostKeys[id] = fingerprint
    }

    private func drop(_ id: UUID, ifSameAs connection: SSHConnection) {
        if connections[id] === connection { connections[id] = nil }
        Task { await connection.close() }
    }

    private static func isStale(_ error: Error, connection: SSHConnection) -> Bool {
        if !connection.isConnected { return true }
        if case CitadelError.channelCreationFailed = error { return true }
        if case SSHClientError.channelCreationFailed = error { return true }
        return false
    }
}
