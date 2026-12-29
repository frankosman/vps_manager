import Foundation
import Security

// Writing keys from the app into `~/.ssh`, so that the plain `ssh` command on this Mac can use them too.
//
// * The private key file is always passphrase-protected (OpenSSH format, aes256-ctr + bcrypt). The app's own copy
//   in its Keychain is not affected. Encryption is done by the system `/usr/bin/ssh-keygen -p`; the passphrase is
//   handed over through a one-shot `SSH_ASKPASS` helper and an environment variable, never as an argument
//   (arguments are visible to every process in `ps`).
// * The passphrase goes into the macOS login keychain exactly where `ssh-add --apple-use-keychain` puts it
//   (service "OpenSSH", account = absolute path of the file), so `ssh` with `UseKeychain yes` finds it.
// * Files are written to a temporary name first and renamed into place, so a half-written key never appears
//   under the real name. Existing files are never overwritten by an export; a rotation replaces the file only if
//   it still contains the expected key, and keeps a `.vpsmanager-<time>.bak` copy.

enum SSHExportError: LocalizedError, Equatable {
    case invalidFileName(String)
    case fileExists(String)
    case keygenMissing
    case keygenFailed(String)
    case verificationFailed
    case passphraseMissing
    case keychainFailed(OSStatus)
    case fileChanged(String)
    case writeFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidFileName(let name):
            "Недопустимое имя файла «\(name)». Разрешены латинские буквы, цифры, точка, дефис и подчёркивание; имя не может начинаться с точки или заканчиваться на .pub."
        case .fileExists(let path):
            "Файл \(path) уже существует. Выберите другое имя — существующие файлы при выгрузке не перезаписываются."
        case .keygenMissing:
            "Не найден /usr/bin/ssh-keygen."
        case .keygenFailed(let output):
            "ssh-keygen не смог зашифровать ключ: \(output.isEmpty ? "нет вывода" : output)"
        case .verificationFailed:
            "Записанный файл не прошёл проверку (ключ не совпал или не расшифровывается). Файл удалён."
        case .passphraseMissing:
            "Ключ в приложении зашифрован, но его passphrase не сохранён — выгрузить его нельзя."
        case .keychainFailed(let status):
            "Не удалось сохранить passphrase в связке ключей macOS: \(SecCopyErrorMessageString(status, nil) as String? ?? "код \(status)")."
        case .fileChanged(let path):
            "Файл \(path) изменён вне приложения (в нём другой ключ), поэтому он не перезаписан."
        case .writeFailed(let reason):
            "Не удалось записать файл: \(reason)"
        }
    }
}

// MARK: - Passphrases in the macOS login keychain

/// Where passphrases for key files in `~/.ssh` are kept.
protocol SSHPassphraseStore: Sendable {
    func passphrase(forKeyAt path: String) -> String?
    func setPassphrase(_ passphrase: String, forKeyAt path: String) throws
}

/// The login keychain item that `ssh-add --apple-use-keychain` and `ssh` with `UseKeychain yes` use.
struct AppleKeychainPassphraseStore: SSHPassphraseStore {
    static let service = "OpenSSH"

    func passphrase(forKeyAt path: String) -> String? {
        SSHKeychainPassphrase.lookup(forKeyAt: URL(fileURLWithPath: path))
    }

    func setPassphrase(_ passphrase: String, forKeyAt path: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: path,
        ]
        let data = Data(passphrase.utf8)
        let update = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw SSHExportError.keychainFailed(update) }

        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrLabel as String] = "SSH: \(path)"
        if let access = Self.accessForSSH(label: "SSH: \(path)") { add[kSecAttrAccess as String] = access }
        var status = SecItemAdd(add as CFDictionary, nil)
        if status != errSecSuccess, add[kSecAttrAccess as String] != nil {
            // Without the custom access list macOS simply asks once when ssh first reads the item.
            add[kSecAttrAccess as String] = nil
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw SSHExportError.keychainFailed(status) }
    }

    /// Lets this app and the system `ssh` / `ssh-add` read the item without a confirmation prompt.
    /// (Legacy file-keychain API: it is the only way to set such a list, and it is what that keychain uses.)
    private static func accessForSSH(label: String) -> SecAccess? {
        var trusted: [SecTrustedApplication] = []
        var me: SecTrustedApplication?
        if SecTrustedApplicationCreateFromPath(nil, &me) == errSecSuccess, let me { trusted.append(me) }
        for path in ["/usr/bin/ssh", "/usr/bin/ssh-add"] {
            var app: SecTrustedApplication?
            if SecTrustedApplicationCreateFromPath(path, &app) == errSecSuccess, let app { trusted.append(app) }
        }
        var access: SecAccess?
        guard SecAccessCreate(label as CFString, trusted as CFArray, &access) == errSecSuccess else { return nil }
        return access
    }
}

// MARK: - Exporter

struct SSHDirectoryExporter: Sendable {
    /// Normally `~/.ssh`; tests use a temporary directory.
    var directory: URL
    var keygen = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    var passphrases: any SSHPassphraseStore
    var now: @Sendable () -> Date = { Date() }

    static var standardDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh", isDirectory: true)
    }

    static let standard = SSHDirectoryExporter(directory: standardDirectory, passphrases: AppleKeychainPassphraseStore())

    struct Written: Equatable, Sendable {
        var privateKey: URL
        var publicKey: URL
        /// Copy of the file that was replaced (rotation only).
        var backup: URL?
        /// The passphrase was created by the app (the user never saw it), so ssh needs `UseKeychain yes`.
        var generatedPassphrase: Bool
    }

    // MARK: Names and paths

    private static let reservedNames: Set<String> = ["config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc"]

    /// Checks a plain file name for `~/.ssh` (no directories, no hidden files, not a `.pub`, not an ssh config file).
    static func validatedFileName(_ raw: String) throws -> String {
        let name = raw.trimmingCharacters(in: .whitespaces)
        let allowed = name.unicodeScalars.allSatisfy {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0))
        }
        guard !name.isEmpty, name.count <= 100, allowed, !name.hasPrefix("."), !name.hasSuffix(".pub"),
              !name.contains(".vpsmanager-"), !reservedNames.contains(name.lowercased()) else {
            throw SSHExportError.invalidFileName(raw)
        }
        return name
    }

    /// Whether `url` is a file directly inside `directory` (where the app is allowed to manage keys).
    func contains(_ url: URL) -> Bool {
        url.standardizedFileURL.deletingLastPathComponent().resolvingSymlinksInPath().path
            == directory.standardizedFileURL.resolvingSymlinksInPath().path
    }

    /// `~/.ssh/name` with `~` for display.
    static func displayPath(_ url: URL) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return url.path.hasPrefix(home + "/") ? "~" + url.path.dropFirst(home.count) : url.path
    }

    /// `SHA256:` fingerprint of the key in a private key file (the public part is readable without a passphrase).
    static func fingerprint(ofKeyFileAt url: URL) -> String? {
        guard let pem = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return (try? OpenSSHKeyParser.parsePrivateKey(pem: pem))?.publicInfo.fingerprint
    }

    /// 32 random characters; the user never types it (it lives in the Keychain).
    static func generatePassphrase(length: Int = 32) -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_")
        var generator = SystemRandomNumberGenerator()
        return String((0..<length).map { _ in alphabet.randomElement(using: &generator)! })
    }

    // MARK: Export / replace

    /// Writes `material` as `directory/fileName` (+ `.pub`). Never overwrites anything.
    /// `passphrase`: nil or empty → a random one is generated and stored in the Keychain.
    func export(_ material: KeyMaterial, publicKeyLine: String, fileName: String, passphrase: String?) throws -> Written {
        let name = try Self.validatedFileName(fileName)
        let target = directory.appendingPathComponent(name)
        let fm = FileManager.default
        for url in [target, publicURL(for: target)] where fm.fileExists(atPath: url.path) {
            throw SSHExportError.fileExists(Self.displayPath(url))
        }
        let chosen = (passphrase?.isEmpty ?? true) ? nil : passphrase
        return try write(material, publicKeyLine: publicKeyLine, to: target, passphrase: chosen, backup: nil)
    }

    /// Replaces the key in an exported file (rotation). Refuses if the file no longer holds `expectedFingerprint`.
    /// The file keeps its passphrase so the user's `ssh` setup keeps working: the one stored in the Keychain for
    /// this path, else `previousPassphrase` (the old key's own one, which the user knows); only if there is
    /// neither (the old file was unencrypted) a new one is generated.
    func replace(
        at target: URL,
        expectedFingerprint: String,
        with material: KeyMaterial,
        publicKeyLine: String,
        previousPassphrase: String? = nil
    ) throws -> Written {
        guard Self.fingerprint(ofKeyFileAt: target) == expectedFingerprint else {
            throw SSHExportError.fileChanged(Self.displayPath(target))
        }
        let stamp = Self.stamp(now())
        let backup = target.deletingLastPathComponent().appendingPathComponent("\(target.lastPathComponent).vpsmanager-\(stamp).bak")
        let fm = FileManager.default
        do {
            try fm.copyItem(at: target, to: backup)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backup.path)
            let pub = publicURL(for: target)
            if fm.fileExists(atPath: pub.path) {
                try? fm.copyItem(at: pub, to: backup.deletingLastPathComponent()
                    .appendingPathComponent("\(pub.lastPathComponent).vpsmanager-\(stamp).bak"))
            }
        } catch {
            throw SSHExportError.writeFailed(describe(error))
        }
        let keep = passphrases.passphrase(forKeyAt: target.path) ?? previousPassphrase.flatMap { $0.isEmpty ? nil : $0 }
        return try write(material, publicKeyLine: publicKeyLine, to: target, passphrase: keep, backup: backup)
    }

    private func publicURL(for target: URL) -> URL {
        target.deletingLastPathComponent().appendingPathComponent(target.lastPathComponent + ".pub")
    }

    private static func stamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMddHHmmss"
        return formatter.string(from: date)
    }

    private func write(_ material: KeyMaterial, publicKeyLine: String, to target: URL, passphrase: String?, backup: URL?) throws -> Written {
        let fm = FileManager.default
        let parsed = try OpenSSHKeyParser.parsePrivateKey(pem: material.pem)
        try ensureDirectory()

        // An already encrypted key (imported with its passphrase) is written as is, with that passphrase.
        let secret: String
        let generated: Bool
        if parsed.isEncrypted {
            guard let own = material.passphrase, !own.isEmpty else { throw SSHExportError.passphraseMissing }
            secret = own
            generated = false
        } else if let passphrase, !passphrase.isEmpty {
            secret = passphrase
            generated = false
        } else {
            secret = Self.generatePassphrase()
            generated = true
        }

        let temp = directory.appendingPathComponent(".vpsmanager-tmp-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: temp) }
        guard fm.createFile(atPath: temp.path, contents: Data(material.pem.utf8), attributes: [.posixPermissions: 0o600]) else {
            throw SSHExportError.writeFailed(Self.displayPath(temp))
        }
        if !parsed.isEncrypted { try encrypt(fileAt: temp, passphrase: secret) }
        try verify(fileAt: temp, passphrase: secret, expectedFingerprint: parsed.publicInfo.fingerprint)

        // The passphrase must be in place before the file appears: an encrypted file nobody can open is useless.
        if passphrases.passphrase(forKeyAt: target.path) != secret {
            try passphrases.setPassphrase(secret, forKeyAt: target.path)
        }
        guard rename(temp.path, target.path) == 0 else {
            throw SSHExportError.writeFailed(String(cString: strerror(errno)))
        }
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)

        let pub = publicURL(for: target)
        let pubTemp = directory.appendingPathComponent(".vpsmanager-tmp-\(UUID().uuidString).pub")
        defer { try? fm.removeItem(at: pubTemp) }
        if fm.createFile(atPath: pubTemp.path, contents: Data((publicKeyLine + "\n").utf8), attributes: [.posixPermissions: 0o644]) {
            _ = rename(pubTemp.path, pub.path)
        }
        return Written(privateKey: target, publicKey: pub, backup: backup, generatedPassphrase: generated)
    }

    private func ensureDirectory() throws {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        if fm.fileExists(atPath: directory.path, isDirectory: &isDirectory) {
            guard isDirectory.boolValue else { throw SSHExportError.writeFailed("\(Self.displayPath(directory)) — не каталог") }
            return
        }
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            throw SSHExportError.writeFailed(describe(error))
        }
    }

    /// Re-reads the written file: same key, encrypted, and (where the app can decrypt that type) the passphrase works.
    private func verify(fileAt url: URL, passphrase: String, expectedFingerprint: String) throws {
        guard let pem = try? String(contentsOf: url, encoding: .utf8),
              let parsed = try? OpenSSHKeyParser.parsePrivateKey(pem: pem),
              parsed.isEncrypted, parsed.publicInfo.fingerprint == expectedFingerprint else {
            throw SSHExportError.verificationFailed
        }
        if !parsed.publicInfo.type.hasPrefix("ecdsa-") { // encrypted ECDSA cannot be decrypted in-app
            guard (try? KeyMaterial(pem: pem, passphrase: passphrase).makeAuthenticationFactory(username: "verify")) != nil else {
                throw SSHExportError.verificationFailed
            }
        }
    }

    /// `ssh-keygen -p` on `url`, new passphrase through a one-shot askpass helper.
    private func encrypt(fileAt url: URL, passphrase: String) throws {
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: keygen.path) else { throw SSHExportError.keygenMissing }

        let helperDirectory = fm.temporaryDirectory.appendingPathComponent("vpsm-askpass-\(UUID().uuidString)")
        try fm.createDirectory(at: helperDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: helperDirectory) }
        let helper = helperDirectory.appendingPathComponent("askpass")
        let script = "#!/bin/sh\nprintf '%s\\n' \"$VPSM_KEY_PASSPHRASE\"\n"
        guard fm.createFile(atPath: helper.path, contents: Data(script.utf8), attributes: [.posixPermissions: 0o700]) else {
            throw SSHExportError.writeFailed(helper.path)
        }

        let process = Process()
        process.executableURL = keygen
        // -P "" is the *old* (empty) passphrase; the new one is asked for twice and answered by the helper.
        process.arguments = ["-p", "-q", "-P", "", "-f", url.path]
        process.environment = [
            "PATH": "/usr/bin:/bin",
            "HOME": fm.homeDirectoryForCurrentUser.path,
            "SSH_ASKPASS": helper.path,
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
            "VPSM_KEY_PASSPHRASE": passphrase,
        ]
        process.standardInput = FileHandle.nullDevice
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output

        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        do {
            try process.run()
        } catch {
            throw SSHExportError.keygenFailed(describe(error))
        }
        if finished.wait(timeout: .now() + 30) == .timedOut {
            process.terminate()
            _ = finished.wait(timeout: .now() + 2)
            throw SSHExportError.keygenFailed("нет ответа 30 секунд")
        }
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard process.terminationStatus == 0 else { throw SSHExportError.keygenFailed(text) }
    }
}

// MARK: - ~/.ssh/config: let ssh take passphrases from the Keychain

enum SSHUseKeychainConfig {
    static let beginMarker = "# >>> VPS Manager: passphrase из связки ключей macOS"
    static let endMarker = "# <<< VPS Manager"

    static let block = """
    \(beginMarker)
    Host *
        IgnoreUnknown UseKeychain
        UseKeychain yes
        AddKeysToAgent yes
    \(endMarker)
    """

    /// Whether the config already sets `UseKeychain` anywhere (then the user decides, the app does not touch it).
    static func mentionsUseKeychain(_ text: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.hasPrefix("#") else { return false }
            let key = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" }).first
            return key?.lowercased() == "usekeychain"
        }
    }

    /// The config with the block appended (nil when nothing needs to change).
    static func updated(_ text: String) -> String? {
        guard !mentionsUseKeychain(text) else { return nil }
        // At the end: values from the user's own Host blocks come first and therefore win.
        let base = text.isEmpty || text.hasSuffix("\n") ? text : text + "\n"
        return base + (base.isEmpty ? "" : "\n") + block + "\n"
    }

    enum Outcome: Equatable, Sendable {
        case alreadyConfigured
        case added(backup: URL?)
    }

    /// Appends the block to `config` (default `~/.ssh/config`) unless `UseKeychain` is already set.
    /// A symlinked config is edited at its real location; the previous version is kept as `.vpsmanager-<time>.bak`.
    static func ensure(config: URL = SSHDirectoryExporter.standardDirectory.appendingPathComponent("config"),
                       now: Date = Date()) throws -> Outcome {
        let fm = FileManager.default
        let real = config.resolvingSymlinksInPath()
        let exists = fm.fileExists(atPath: real.path)
        let current = exists ? ((try? String(contentsOf: real, encoding: .utf8)) ?? "") : ""
        guard let next = updated(current) else { return .alreadyConfigured }

        var backup: URL?
        do {
            if exists {
                let formatter = DateFormatter()
                formatter.locale = Locale(identifier: "en_US_POSIX")
                formatter.timeZone = TimeZone(identifier: "UTC")
                formatter.dateFormat = "yyyyMMddHHmmss"
                let copy = real.deletingLastPathComponent()
                    .appendingPathComponent("\(real.lastPathComponent).vpsmanager-\(formatter.string(from: now)).bak")
                try fm.copyItem(at: real, to: copy)
                backup = copy
            } else {
                try fm.createDirectory(at: real.deletingLastPathComponent(), withIntermediateDirectories: true,
                                       attributes: [.posixPermissions: 0o700])
            }
            let mode = (try? fm.attributesOfItem(atPath: real.path)[.posixPermissions] as? Int) ?? 0o600
            try Data(next.utf8).write(to: real, options: .atomic)
            try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: real.path)
        } catch {
            throw SSHExportError.writeFailed(describe(error))
        }
        return .added(backup: backup)
    }
}
