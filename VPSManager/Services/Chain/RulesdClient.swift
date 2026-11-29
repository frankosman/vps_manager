import Foundation

enum RulesdError: LocalizedError, Equatable {
    /// rulesd answered with `{"error": …}`.
    case server(code: String, message: String, detail: String?)
    /// No JSON at all: sudo asked for a password, the binary is missing, the shell failed…
    case transport(String)
    /// The server speaks a different contract version than this build of the app.
    case apiMismatch(server: Int, app: Int)
    case notInstalled

    var errorDescription: String? {
        switch self {
        case .server(_, let message, let detail):
            if let detail, !detail.isEmpty { return "\(message): \(detail)" }
            return message
        case .transport(let output):
            if output.contains("a password is required") || output.contains("password is required") {
                return "Нужен root или sudo без пароля (sudo -n). Вывод: \(output)"
            }
            return "rulesd не ответил JSON: \(output.isEmpty ? "пустой вывод" : output)"
        case .apiMismatch(let server, let app):
            server > app
                ? "Серверная часть новее приложения (api \(server), приложение знает \(app)). Обновите VPS Manager."
                : "Серверная часть устарела (api \(server), нужен \(app)). Обновите узел из раздела «Цепочка»."
        case .notInstalled:
            "rulesd на сервере не установлен"
        }
    }

    var code: String? {
        if case .server(let code, _, _) = self { return code }
        return nil
    }
}

/// Typed calls to `rulesd … --json` over SSH. Every call runs as root (directly or through `sudo -n`).
/// Inputs that may be large or secret (rules, keys, PROXY_URL) go through a file uploaded by SFTP into a private
/// staging directory, never through the command line: `/proc/<pid>/cmdline` is world-readable on Linux.
struct RulesdClient: Sendable {
    static let supportedAPI = 1
    static let installedBinary = "/usr/local/bin/rulesd"

    let pool: SSHConnectionPool
    var uploader: RemoteUploader { RemoteUploader(pool: pool) }

    // MARK: - Calls

    /// nil when rulesd is not installed on the server.
    func version(on server: ServerConfig) async throws -> RulesdVersion? {
        let probe = try await pool.run("command -v \(Self.installedBinary) >/dev/null 2>&1 && echo yes || echo no", on: server, timeout: 20)
        guard probe.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "yes" else { return nil }
        // `version` needs no root.
        let result = try await pool.run("\(Self.installedBinary) version --json", on: server, timeout: 20)
        return try Self.decode(RulesdVersion.self, from: result)
    }

    /// Fails with `apiMismatch` / `notInstalled` unless the installed rulesd speaks our contract.
    func requireCompatible(on server: ServerConfig) async throws -> RulesdVersion {
        guard let version = try await version(on: server), version.installed else { throw RulesdError.notInstalled }
        guard version.api == Self.supportedAPI else {
            throw RulesdError.apiMismatch(server: version.api, app: Self.supportedAPI)
        }
        return version
    }

    func rules(on server: ServerConfig) async throws -> RulesSet {
        try await call(["rules", "show"], on: server)
    }

    /// Replaces the whole rule set if the server still has `revision`; otherwise throws `revision_conflict`.
    func replaceRules(_ replacement: RulesReplacement, ifRevision revision: String, on server: ServerConfig) async throws -> RevisionChange {
        let data = try JSONEncoder().encode(replacement)
        return try await withStagedFile(data, named: "rules.json", on: server) { path in
            try await call(["rules", "replace", "--file", path, "--if-revision", revision], on: server)
        }
    }

    func node(on server: ServerConfig) async throws -> NodeDescription {
        try await call(["node", "show"], on: server)
    }

    func route(_ target: String, on server: ServerConfig) async throws -> RouteResult {
        try await call(["route", target], on: server)
    }

    func diff(on server: ServerConfig) async throws -> RulesDiff {
        try await call(["diff"], on: server)
    }

    func apply(on server: ServerConfig) async throws -> ApplyResult {
        try await call(["apply"], on: server, timeout: 90)
    }

    func history(on server: ServerConfig) async throws -> HistoryList {
        try await call(["history"], on: server)
    }

    func rollback(to id: String, on server: ServerConfig) async throws -> ApplyResult {
        try await call(["rollback", id], on: server, timeout: 90)
    }

    func status(on server: ServerConfig) async throws -> NodeStatus {
        try await call(["status"], on: server, timeout: 30)
    }

    func doctor(on server: ServerConfig) async throws -> DoctorReport {
        try await call(["doctor"], on: server)
    }

    /// `binary` is the staged rulesd on a fresh server, the installed one on updates.
    func install(role: ChainRole, releaseDirectory: String, binary: String, on server: ServerConfig) async throws -> InstallResult {
        try await call(["install", "--role", role.rawValue, "--release-dir", releaseDirectory], binary: binary, on: server, timeout: 180)
    }

    func uninstall(purge: Bool, on server: ServerConfig) async throws -> UninstallResult {
        try await call(["uninstall"] + (purge ? ["--purge"] : []), on: server, timeout: 120)
    }

    func linkKeygen(on ingress: ServerConfig) async throws -> LinkKey {
        try await call(["link", "keygen"], on: ingress)
    }

    func linkAuthorize(name: String, publicKey: String, on egress: ServerConfig) async throws -> LinkAuthorization {
        try await withStagedFile(Data((publicKey + "\n").utf8), named: "link.pub", on: egress) { path in
            try await call(["link", "authorize", "--name", name, "--public-key-file", path], on: egress)
        }
    }

    func linkRevoke(name: String, on egress: ServerConfig) async throws -> LinkRemoved {
        try await call(["link", "revoke", "--name", name], on: egress)
    }

    /// Creates `selfvpn-link@<name>` on the ingress. `group`: add the outbound to this fallback group.
    func linkAdd(
        name: String,
        egress: ServerConfig,
        hostKey: String,
        group: String?,
        on ingress: ServerConfig
    ) async throws -> LinkAdded {
        try await withStagedFile(Data((hostKey + "\n").utf8), named: "egress-host.pub", on: ingress) { path in
            var args = ["link", "add", "--name", name, "--host", egress.host, "--port", String(egress.port), "--host-key-file", path]
            if let group { args += ["--group", group] }
            return try await call(args, on: ingress, timeout: 60)
        }
    }

    func linkRemove(name: String, on ingress: ServerConfig) async throws -> LinkRemoved {
        try await call(["link", "remove", "--name", name], on: ingress)
    }

    func secretStatus(on server: ServerConfig) async throws -> SecretStatus {
        try await call(["secret", "status"], on: server)
    }

    /// The value travels by SFTP into a 0700 directory; rulesd deletes the file right after reading it.
    func setSecret(name: String, value: String, on server: ServerConfig) async throws -> SecretSetResult {
        try await withStagedFile(Data(value.utf8), named: "secret", on: server) { path in
            try await call(["secret", "set", "--name", name, "--file", path], on: server)
        }
    }

    func unsetSecret(name: String, on server: ServerConfig) async throws -> SecretSetResult {
        try await call(["secret", "unset", "--name", name], on: server)
    }

    // MARK: - Plumbing

    func call<T: Decodable>(
        _ arguments: [String],
        binary: String = RulesdClient.installedBinary,
        on server: ServerConfig,
        timeout: TimeInterval = 45
    ) async throws -> T {
        let command = Self.command(arguments, binary: binary)
        let result = try await pool.run(command, on: server, timeout: timeout)
        return try Self.decode(T.self, from: result)
    }

    /// `rulesd <args> --json`, every argument quoted, run as root.
    static func command(_ arguments: [String], binary: String = installedBinary) -> String {
        let line = ([binary] + arguments + ["--json"]).map(shellQuote).joined(separator: " ")
        return ServiceCommands.asRoot(line)
    }

    static func decode<T: Decodable>(_ type: T.Type, from result: ExecResult) throws -> T {
        let data = Data(result.stdout.utf8)
        if result.succeeded, let value = try? JSONDecoder().decode(T.self, from: data) {
            return value
        }
        if let body = try? JSONDecoder().decode(RulesdErrorBody.self, from: data) {
            throw RulesdError.server(code: body.error.code, message: body.error.message, detail: body.error.detail)
        }
        if result.succeeded {
            // Valid exit code but an unexpected shape: a contract bug, report it verbatim.
            do {
                return try JSONDecoder().decode(T.self, from: data)
            } catch {
                throw RulesdError.transport("ответ не совпал с контрактом: \(describe(error))")
            }
        }
        throw RulesdError.transport(result.combinedOutput)
    }

    private func withStagedFile<T: Sendable>(
        _ data: Data,
        named name: String,
        on server: ServerConfig,
        _ body: @Sendable (String) async throws -> T
    ) async throws -> T {
        let uploader = uploader
        let dir = try await uploader.makeStagingDirectory(on: server)
        do {
            let path = dir + "/" + name
            try await uploader.upload(data, to: path, mode: "0600", on: server)
            let value = try await body(path)
            await uploader.cleanup(dir, on: server)
            return value
        } catch {
            await uploader.cleanup(dir, on: server)
            throw error
        }
    }
}
