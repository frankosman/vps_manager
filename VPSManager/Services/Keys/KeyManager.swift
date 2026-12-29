import Foundation
import Observation
import SwiftData

enum KeyManagerError: LocalizedError {
    case remoteFailed(String)
    case keyInUse([String])
    case activeKeyOnServer
    case sameKey
    case duplicate(String)
    case notFound

    var errorDescription: String? {
        switch self {
        case .remoteFailed(let output):
            "Команда на сервере завершилась с ошибкой: \(output.isEmpty ? "нет вывода" : output)"
        case .keyInUse(let servers):
            "Ключ используется для входа на серверы: \(servers.joined(separator: ", ")). Сначала замените его (ротация)."
        case .activeKeyOnServer:
            "Это ключ, по которому приложение входит на сервер. Его отзыв закроет доступ — сначала выполните ротацию на другой ключ."
        case .sameKey:
            "Этот ключ уже используется для входа на сервер."
        case .duplicate(let name):
            "Такой ключ уже есть в списке: «\(name)»."
        case .notFound:
            "Ключ не найден."
        }
    }
}

struct RotationResult {
    var oldKeyRevoked: Bool
    var warning: String?
    /// What happened to the key file in `~/.ssh` (nil when the old key had none).
    var fileNote: String?
}

/// Result of writing a key into `~/.ssh`.
struct SSHExportSummary: Equatable {
    var written: SSHDirectoryExporter.Written
    /// nil: the user did not ask to touch `~/.ssh/config`.
    var config: SSHUseKeychainConfig.Outcome?
}

/// Creates, imports, deletes keys and installs/revokes them on servers.
@MainActor
@Observable
final class KeyManager {
    private let context: ModelContext
    private let keychain: KeychainStore
    private let pool: SSHConnectionPool
    private let exporter: SSHDirectoryExporter

    init(
        context: ModelContext,
        keychain: KeychainStore = .shared,
        pool: SSHConnectionPool,
        exporter: SSHDirectoryExporter = .standard
    ) {
        self.context = context
        self.keychain = keychain
        self.pool = pool
        self.exporter = exporter
    }

    // MARK: Create / import

    @discardableResult
    func generate(name: String) throws -> SSHKeyRecord {
        let material = KeyMaterial.generateEd25519(comment: "vpsmanager-\(sanitized(name))")
        return try store(material, name: name)
    }

    /// The `authorized_keys` line that will be stored for (and installed with) a key of this name.
    func publicKeyLine(for material: KeyMaterial, name: String) throws -> String {
        try material.publicInfo.authorizedKeysLine(comment: sanitized(name))
    }

    /// Persists a key (Keychain + SwiftData). Throws on duplicates.
    @discardableResult
    func store(_ material: KeyMaterial, name: String) throws -> SSHKeyRecord {
        let info = try material.publicInfo
        let fingerprint = info.fingerprint
        let existing = try context.fetch(FetchDescriptor<SSHKeyRecord>())
        if let dup = existing.first(where: { $0.fingerprint == fingerprint }) {
            throw KeyManagerError.duplicate(dup.name)
        }
        let id = UUID()
        try keychain.setKey(material, id: id)
        let comment = sanitized(name)
        let record = SSHKeyRecord(
            id: id,
            name: name,
            type: info.type,
            publicKey: info.authorizedKeysLine(comment: comment),
            fingerprint: fingerprint
        )
        context.insert(record)
        do {
            try context.save()
        } catch {
            try? keychain.deleteKey(id: id)
            throw error
        }
        return record
    }

    /// Imports an OpenSSH private key file (e.g. from `~/.ssh`).
    @discardableResult
    func importKey(from url: URL, name: String, passphrase: String?) throws -> SSHKeyRecord {
        let pem = try String(contentsOf: url, encoding: .utf8)
        let material = KeyMaterial(pem: pem, passphrase: (passphrase?.isEmpty ?? true) ? nil : passphrase)
        // Validates format, supported type and passphrase.
        _ = try material.makeAuthenticationFactory(username: "probe")
        let record = try store(material, name: name)
        // A key taken from ~/.ssh stays linked to its file: a later rotation rewrites that file too.
        if exporter.contains(url) {
            record.sshFilePath = url.standardizedFileURL.path
            try context.save()
        }
        return record
    }

    // MARK: ~/.ssh

    /// Suggested file name for exporting a key to `~/.ssh`.
    func suggestedFileName(for key: SSHKeyRecord) -> String {
        "vpsmanager_\(sanitized(key.name))"
    }

    /// Whether `~/.ssh/config` already sets `UseKeychain`.
    func sshConfigUsesKeychain() -> Bool {
        let config = exporter.directory.appendingPathComponent("config").resolvingSymlinksInPath()
        guard let text = try? String(contentsOf: config, encoding: .utf8) else { return false }
        return SSHUseKeychainConfig.mentionsUseKeychain(text)
    }

    /// Writes the key into `~/.ssh` (passphrase-protected, passphrase in the macOS Keychain) and links the record
    /// to the file. `passphrase` nil or empty → generated. `configureUseKeychain` → also adds `UseKeychain yes` to
    /// `~/.ssh/config` if it is not set there yet.
    func exportToSSHDirectory(
        _ key: SSHKeyRecord,
        fileName: String,
        passphrase: String?,
        configureUseKeychain: Bool
    ) async throws -> SSHExportSummary {
        let material = try keychain.key(id: key.id)
        let exporter = exporter
        let publicKeyLine = key.publicKey
        let written = try await Task.detached {
            try exporter.export(material, publicKeyLine: publicKeyLine, fileName: fileName, passphrase: passphrase)
        }.value
        key.sshFilePath = written.privateKey.path
        try context.save()
        var config: SSHUseKeychainConfig.Outcome?
        if configureUseKeychain {
            config = try SSHUseKeychainConfig.ensure(config: exporter.directory.appendingPathComponent("config"))
        }
        return SSHExportSummary(written: written, config: config)
    }

    /// Forgets the link to the file in `~/.ssh` (the file itself is left alone).
    func unlinkSSHFile(_ key: SSHKeyRecord) throws {
        key.sshFilePath = nil
        try context.save()
    }

    /// State of the linked file: nil if there is none, otherwise whether it still holds this key.
    func sshFileStatus(_ key: SSHKeyRecord) -> SSHFileStatus? {
        guard let path = key.sshFilePath else { return nil }
        let url = URL(fileURLWithPath: path)
        guard FileManager.default.fileExists(atPath: path) else { return .missing(url) }
        return SSHDirectoryExporter.fingerprint(ofKeyFileAt: url) == key.fingerprint ? .current(url) : .changed(url)
    }

    /// Whether the file at `url` is an encrypted OpenSSH key (so the UI can ask for a passphrase).
    func isEncrypted(fileAt url: URL) throws -> Bool {
        let pem = try String(contentsOf: url, encoding: .utf8)
        return try OpenSSHKeyParser.parsePrivateKey(pem: pem).isEncrypted
    }

    /// Private key candidates in `~/.ssh` (OpenSSH format, not `.pub`).
    func candidatesInSSHDirectory() -> [URL] {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: dir, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles]
        ) else { return [] }
        return items
            .filter { $0.pathExtension != "pub" }
            .filter { url in
                guard let head = try? String(contentsOf: url, encoding: .utf8).prefix(40) else { return false }
                return head.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY")
            }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    /// Fingerprints of keys already stored in the app (to mark system keys as imported).
    func importedFingerprints() -> Set<String> {
        let records = (try? context.fetch(FetchDescriptor<SSHKeyRecord>())) ?? []
        return Set(records.map(\.fingerprint))
    }

    func rename(_ key: SSHKeyRecord, to name: String) throws {
        key.name = name
        try context.save()
    }

    enum SSHFileStatus: Equatable {
        case current(URL)
        case changed(URL)
        case missing(URL)
    }

    func delete(_ key: SSHKeyRecord) throws {
        let servers = try context.fetch(FetchDescriptor<Server>())
        let users = servers.filter { $0.keyID == key.id }.map(\.name)
        guard users.isEmpty else { throw KeyManagerError.keyInUse(users) }
        try keychain.deleteKey(id: key.id)
        context.delete(key)
        try context.save()
    }

    func material(for key: SSHKeyRecord) throws -> KeyMaterial {
        try keychain.key(id: key.id)
    }

    // MARK: Remote operations

    /// Installs the key into the server's `authorized_keys` (using the server's current login key).
    func install(_ key: SSHKeyRecord, on server: Server) async throws {
        let script = try AuthorizedKeys.installScript(publicKeyLine: key.publicKey)
        let result = try await pool.run(script, on: server.config, timeout: 20)
        guard result.succeeded else { throw KeyManagerError.remoteFailed(result.combinedOutput) }
        if !key.installedOn.contains(server.id) { key.installedOn.append(server.id) }
        try context.save()
    }

    /// Removes the key from the server's `authorized_keys`. Refuses to remove the key the app logs in with.
    func revoke(_ key: SSHKeyRecord, from server: Server) async throws {
        if server.keyID == key.id { throw KeyManagerError.activeKeyOnServer }
        let script = try AuthorizedKeys.revokeScript(publicKeyLine: key.publicKey)
        let result = try await pool.run(script, on: server.config, timeout: 20)
        guard result.succeeded else { throw KeyManagerError.remoteFailed(result.combinedOutput) }
        key.installedOn.removeAll { $0 == server.id }
        try context.save()
    }

    /// Replaces the server's login key: install new -> verify login with it -> switch -> revoke old.
    func rotate(server: Server, to newKey: SSHKeyRecord) async throws -> RotationResult {
        guard server.keyID != newKey.id else { throw KeyManagerError.sameKey }

        // The proof login below pins the host key and cannot ask the user. Make sure a key is known *before*
        // anything is installed, otherwise a failed check would leave an extra key in authorized_keys.
        var hostKeyLine = server.hostKey
        if hostKeyLine == nil {
            _ = try await pool.connection(for: server.config) // trust-on-first-use through the pool's prompter
            hostKeyLine = await pool.learnedHostKey(for: server.id) ?? server.hostKey
        }
        guard let hostKeyLine else { throw SSHError.hostKeyUnverifiable }

        let wasInstalled = newKey.installedOn.contains(server.id)
        try await install(newKey, on: server)

        // Prove the new key really works before abandoning the old one; undo the installation if it does not.
        do {
            let material = try keychain.key(id: newKey.id)
            let probe = try await SSHConnection.connect(
                host: server.host,
                port: server.port,
                username: server.username,
                auth: .key(material),
                pinnedHostKey: hostKeyLine,
                prompter: nil,
                compatibilityMode: server.compatibilityMode
            )
            let check: ExecResult
            do {
                check = try await probe.run("echo vpsmanager-ok", timeout: 15)
            } catch {
                await probe.close()
                throw error
            }
            await probe.close()
            guard check.succeeded, check.stdout.contains("vpsmanager-ok") else {
                throw KeyManagerError.remoteFailed(check.combinedOutput)
            }
        } catch {
            if !wasInstalled { await rollbackInstall(newKey, on: server) }
            throw error
        }

        let oldID = server.keyID
        server.keyID = newKey.id
        try context.save()
        await pool.forget(server.id)

        var result = RotationResult(oldKeyRevoked: false, warning: nil)
        guard let oldID, let old = try context.fetch(FetchDescriptor<SSHKeyRecord>()).first(where: { $0.id == oldID }) else {
            return result
        }

        // The old key may also live in ~/.ssh for the plain `ssh` command. Keep that file in step with the login key.
        switch await updateSSHFile(retiring: old, for: server, newKey: newKey) {
        case .unchanged:
            break
        case .note(let note):
            result.fileNote = note
        case .keepOldKey(let reason):
            // Revoking now would break `ssh` from the terminal: the file still holds the old key.
            result.warning = "Ротация выполнена, но \(reason) Старый ключ на сервере оставлен, чтобы ssh из терминала продолжал работать; удалите его вручную, когда файл будет в порядке."
            return result
        }

        do {
            let script = try AuthorizedKeys.revokeScript(publicKeyLine: old.publicKey)
            let revoke = try await pool.run(script, on: server.config, timeout: 20)
            if revoke.succeeded {
                old.installedOn.removeAll { $0 == server.id }
                try context.save()
                result.oldKeyRevoked = true
            } else {
                result.warning = "Не удалось удалить старый ключ с сервера: \(revoke.combinedOutput)"
            }
        } catch {
            result.warning = "Не удалось удалить старый ключ с сервера: \(describe(error))"
        }
        return result
    }

    private enum FileUpdate {
        case unchanged
        case note(String)
        case keepOldKey(String)
    }

    /// After `server` switched from `old` to `newKey`: rewrites the old key's file in `~/.ssh` with the new key,
    /// but only once no other server still logs in with the old key (otherwise their `ssh` would break).
    private func updateSSHFile(retiring old: SSHKeyRecord, for server: Server, newKey: SSHKeyRecord) async -> FileUpdate {
        guard let path = old.sshFilePath else { return .unchanged }
        let url = URL(fileURLWithPath: path)
        let shown = SSHDirectoryExporter.displayPath(url)

        let stillUsing = ((try? context.fetch(FetchDescriptor<Server>())) ?? [])
            .filter { $0.keyID == old.id && $0.id != server.id }
            .map(\.name)
        if !stillUsing.isEmpty {
            return .note("Файл \(shown) оставлен со старым ключом: по нему ещё входят на \(stillUsing.joined(separator: ", ")). ssh из терминала на «\(server.name)» с этим файлом больше не войдёт. Когда переведёте остальные серверы на новый ключ, файл обновится автоматически, либо выгрузите новый ключ в ~/.ssh отдельно.")
        }
        if let own = newKey.sshFilePath {
            return .note("У нового ключа уже есть свой файл \(SSHDirectoryExporter.displayPath(URL(fileURLWithPath: own))); файл \(shown) со старым ключом не тронут.")
        }
        guard FileManager.default.fileExists(atPath: path) else {
            old.sshFilePath = nil
            try? context.save()
            return .note("Файла \(shown) больше нет, связь с ним убрана.")
        }

        let exporter = exporter
        let expected = old.fingerprint
        let publicKeyLine = newKey.publicKey
        do {
            let material = try keychain.key(id: newKey.id)
            let previousPassphrase = (try? keychain.key(id: old.id))?.passphrase
            let written = try await Task.detached {
                try exporter.replace(
                    at: url, expectedFingerprint: expected, with: material,
                    publicKeyLine: publicKeyLine, previousPassphrase: previousPassphrase
                )
            }.value
            old.sshFilePath = nil
            newKey.sshFilePath = written.privateKey.path
            try context.save()
            let backup = written.backup.map { " Копия старого файла: \(SSHDirectoryExporter.displayPath($0))." } ?? ""
            return .note("Файл \(shown) обновлён новым ключом.\(backup)")
        } catch {
            return .keepOldKey("файл \(shown) не обновлён: \(describe(error))")
        }
    }

    /// Best effort: removes a just-installed key through the still-working old login.
    private func rollbackInstall(_ key: SSHKeyRecord, on server: Server) async {
        guard let script = try? AuthorizedKeys.revokeScript(publicKeyLine: key.publicKey) else { return }
        if let result = try? await pool.run(script, on: server.config, timeout: 20), result.succeeded {
            key.installedOn.removeAll { $0 == server.id }
            try? context.save()
        }
    }

    // MARK: Helpers

    private func sanitized(_ name: String) -> String {
        let allowed = name.unicodeScalars.map { scalar -> Character in
            (scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "-_.".unicodeScalars.contains(scalar)))
                ? Character(scalar) : "-"
        }
        let result = String(allowed).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return result.isEmpty ? "key" : result
    }
}
