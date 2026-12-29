import SwiftData
import XCTest
@testable import VPSManager

/// Passphrases in memory instead of the login keychain.
final class MemoryPassphraseStore: SSHPassphraseStore, @unchecked Sendable { // `items` only under `lock`
    private let lock = NSLock()
    private var items: [String: String] = [:]
    var failWrites = false

    func passphrase(forKeyAt path: String) -> String? { lock.withLock { items[path] } }

    func setPassphrase(_ passphrase: String, forKeyAt path: String) throws {
        if failWrites { throw SSHExportError.keychainFailed(-25308) }
        lock.withLock { items[path] = passphrase }
    }
}

final class SSHExportTests: XCTestCase {
    private var directory: URL!
    private var store: MemoryPassphraseStore!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-dotssh-\(UUID().uuidString)")
        store = MemoryPassphraseStore()
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen"), "needs /usr/bin/ssh-keygen")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var exporter: SSHDirectoryExporter {
        SSHDirectoryExporter(directory: directory, passphrases: store, now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    private func permissions(_ url: URL) throws -> Int {
        try XCTUnwrap(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int)
    }

    private func leftovers() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.contains("vpsmanager-tmp") }
    }

    // MARK: File names

    func testFileNameValidation() throws {
        XCTAssertEqual(try SSHDirectoryExporter.validatedFileName(" vps_ed25519 "), "vps_ed25519")
        XCTAssertEqual(try SSHDirectoryExporter.validatedFileName("id_ed25519-work.2"), "id_ed25519-work.2")
        for bad in ["", ".hidden", "../evil", "a/b", "key.pub", "config", "known_hosts", "authorized_keys",
                    "ключ", "a b", "x.vpsmanager-1.bak", String(repeating: "a", count: 101)] {
            XCTAssertThrowsError(try SSHDirectoryExporter.validatedFileName(bad), "should reject \(bad)")
        }
    }

    // MARK: Export

    func testExportWritesEncryptedKeyWithGeneratedPassphraseInTheKeychain() throws {
        let material = KeyMaterial.generateEd25519(comment: "test")
        let line = try material.publicInfo.authorizedKeysLine(comment: "test")
        let written = try exporter.export(material, publicKeyLine: line, fileName: "vps_test", passphrase: nil)

        XCTAssertEqual(written.privateKey, directory.appendingPathComponent("vps_test"))
        XCTAssertTrue(written.generatedPassphrase)
        XCTAssertNil(written.backup)
        XCTAssertEqual(try permissions(written.privateKey), 0o600)
        XCTAssertEqual(try permissions(written.publicKey), 0o644)
        XCTAssertEqual(try permissions(directory), 0o700, "a missing ~/.ssh is created owner-only")
        XCTAssertEqual(try String(contentsOf: written.publicKey, encoding: .utf8), line + "\n")
        XCTAssertEqual(try leftovers(), [])

        let pem = try String(contentsOf: written.privateKey, encoding: .utf8)
        let parsed = try OpenSSHKeyParser.parsePrivateKey(pem: pem)
        XCTAssertTrue(parsed.isEncrypted, "the file on disk must never be unencrypted")
        XCTAssertEqual(parsed.publicInfo.fingerprint, try material.publicInfo.fingerprint)

        let passphrase = try XCTUnwrap(store.passphrase(forKeyAt: written.privateKey.path))
        XCTAssertGreaterThanOrEqual(passphrase.count, 32)
        XCTAssertNoThrow(try KeyMaterial(pem: pem, passphrase: passphrase).makeAuthenticationFactory(username: "u"))
        XCTAssertThrowsError(try KeyMaterial(pem: pem, passphrase: "wrong").makeAuthenticationFactory(username: "u"))
    }

    func testExportWithOwnPassphrase() throws {
        let material = KeyMaterial.generateEd25519(comment: "own")
        let written = try exporter.export(
            material, publicKeyLine: try material.publicInfo.authorizedKeysLine(comment: "own"),
            fileName: "own", passphrase: "correct horse battery"
        )
        XCTAssertFalse(written.generatedPassphrase)
        XCTAssertEqual(store.passphrase(forKeyAt: written.privateKey.path), "correct horse battery")
        let pem = try String(contentsOf: written.privateKey, encoding: .utf8)
        XCTAssertNoThrow(try KeyMaterial(pem: pem, passphrase: "correct horse battery").makeAuthenticationFactory(username: "u"))
    }

    func testPlainSSHKeygenAcceptsTheExportedFile() throws {
        // The real consumer is OpenSSH, not the app's parser.
        let material = KeyMaterial.generateEd25519(comment: "interop")
        let written = try exporter.export(
            material, publicKeyLine: try material.publicInfo.authorizedKeysLine(comment: "interop"),
            fileName: "interop", passphrase: "interop-pass-123"
        )
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        process.arguments = ["-y", "-P", "interop-pass-123", "-f", written.privateKey.path]
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        let derived = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertTrue(derived.hasPrefix(try material.publicInfo.authorizedKeysLine()), derived)
    }

    func testAlreadyEncryptedKeyIsWrittenAsIsWithItsOwnPassphrase() throws {
        let material = KeyMaterial(pem: TestKeys.encryptedPEM, passphrase: TestKeys.encryptedPassphrase)
        let written = try exporter.export(
            material, publicKeyLine: try material.publicInfo.authorizedKeysLine(comment: "enc"),
            fileName: "enc", passphrase: "ignored-because-already-encrypted"
        )
        XCTAssertFalse(written.generatedPassphrase)
        XCTAssertEqual(try String(contentsOf: written.privateKey, encoding: .utf8), TestKeys.encryptedPEM)
        XCTAssertEqual(store.passphrase(forKeyAt: written.privateKey.path), TestKeys.encryptedPassphrase)
    }

    func testEncryptedKeyWithoutStoredPassphraseIsRefused() {
        let material = KeyMaterial(pem: TestKeys.encryptedPEM, passphrase: nil)
        XCTAssertThrowsError(try exporter.export(material, publicKeyLine: "x", fileName: "enc", passphrase: nil)) {
            XCTAssertEqual($0 as? SSHExportError, .passphraseMissing)
        }
    }

    func testExportNeverOverwrites() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try "mine".write(to: directory.appendingPathComponent("taken"), atomically: true, encoding: .utf8)
        try "mine".write(to: directory.appendingPathComponent("half.pub"), atomically: true, encoding: .utf8)
        let material = KeyMaterial.generateEd25519(comment: "x")
        for name in ["taken", "half"] {
            XCTAssertThrowsError(try exporter.export(material, publicKeyLine: "x", fileName: name, passphrase: nil)) {
                guard case .fileExists? = $0 as? SSHExportError else { return XCTFail("\($0)") }
            }
        }
        XCTAssertEqual(try String(contentsOf: directory.appendingPathComponent("taken"), encoding: .utf8), "mine")
    }

    func testKeychainFailureLeavesNoFileBehind() throws {
        store.failWrites = true
        let material = KeyMaterial.generateEd25519(comment: "x")
        XCTAssertThrowsError(try exporter.export(
            material, publicKeyLine: try material.publicInfo.authorizedKeysLine(), fileName: "nokeychain", passphrase: nil
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("nokeychain").path),
                       "an encrypted file whose passphrase is lost must not appear")
        XCTAssertEqual(try leftovers(), [])
    }

    // MARK: Replace (rotation)

    func testReplaceKeepsPassphraseAndBacksUpTheOldFile() throws {
        let old = KeyMaterial.generateEd25519(comment: "old")
        let first = try exporter.export(
            old, publicKeyLine: try old.publicInfo.authorizedKeysLine(comment: "old"), fileName: "rot", passphrase: nil
        )
        let passphrase = try XCTUnwrap(store.passphrase(forKeyAt: first.privateKey.path))
        let oldText = try String(contentsOf: first.privateKey, encoding: .utf8)

        let new = KeyMaterial.generateEd25519(comment: "new")
        let written = try exporter.replace(
            at: first.privateKey, expectedFingerprint: try old.publicInfo.fingerprint,
            with: new, publicKeyLine: try new.publicInfo.authorizedKeysLine(comment: "new")
        )

        XCTAssertEqual(SSHDirectoryExporter.fingerprint(ofKeyFileAt: written.privateKey), try new.publicInfo.fingerprint)
        XCTAssertEqual(store.passphrase(forKeyAt: written.privateKey.path), passphrase, "ssh setup must keep working")
        let pem = try String(contentsOf: written.privateKey, encoding: .utf8)
        XCTAssertNoThrow(try KeyMaterial(pem: pem, passphrase: passphrase).makeAuthenticationFactory(username: "u"))
        XCTAssertFalse(written.generatedPassphrase)

        let backup = try XCTUnwrap(written.backup)
        XCTAssertEqual(backup.lastPathComponent, "rot.vpsmanager-20270115080000.bak")
        XCTAssertEqual(try String(contentsOf: backup, encoding: .utf8), oldText)
        XCTAssertEqual(try permissions(backup), 0o600)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("rot.pub.vpsmanager-20270115080000.bak").path))
        XCTAssertTrue(try String(contentsOf: written.publicKey, encoding: .utf8).contains("new"))
    }

    func testReplaceUsesTheOldKeysOwnPassphraseWhenTheKeychainHasNone() throws {
        // A key imported from ~/.ssh whose passphrase the user types by hand (not in the macOS keychain).
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let target = directory.appendingPathComponent("typed")
        try TestKeys.encryptedPEM.write(to: target, atomically: true, encoding: .utf8)

        let new = KeyMaterial.generateEd25519(comment: "new")
        let written = try exporter.replace(
            at: target, expectedFingerprint: TestKeys.encryptedFingerprint, with: new,
            publicKeyLine: try new.publicInfo.authorizedKeysLine(), previousPassphrase: TestKeys.encryptedPassphrase
        )
        XCTAssertFalse(written.generatedPassphrase)
        let pem = try String(contentsOf: written.privateKey, encoding: .utf8)
        XCTAssertNoThrow(try KeyMaterial(pem: pem, passphrase: TestKeys.encryptedPassphrase).makeAuthenticationFactory(username: "u"))
    }

    func testReplaceRefusesAFileChangedOutsideTheApp() throws {
        let old = KeyMaterial.generateEd25519(comment: "old")
        let first = try exporter.export(old, publicKeyLine: try old.publicInfo.authorizedKeysLine(), fileName: "changed", passphrase: nil)
        let other = KeyMaterial.generateEd25519(comment: "other")
        try other.pem.write(to: first.privateKey, atomically: true, encoding: .utf8)

        let new = KeyMaterial.generateEd25519(comment: "new")
        XCTAssertThrowsError(try exporter.replace(
            at: first.privateKey, expectedFingerprint: try old.publicInfo.fingerprint,
            with: new, publicKeyLine: try new.publicInfo.authorizedKeysLine()
        )) {
            guard case .fileChanged? = $0 as? SSHExportError else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(try String(contentsOf: first.privateKey, encoding: .utf8), other.pem, "the user's file is left alone")
    }

    // MARK: ~/.ssh/config

    func testUseKeychainBlockIsAppendedOnlyWhenMissing() {
        XCTAssertFalse(SSHUseKeychainConfig.mentionsUseKeychain("Host a\n    # UseKeychain yes\n"))
        XCTAssertTrue(SSHUseKeychainConfig.mentionsUseKeychain("Host *\n\tusekeychain no\n"))
        XCTAssertTrue(SSHUseKeychainConfig.mentionsUseKeychain("UseKeychain=yes\n"))

        let text = "Host work\n    HostName 10.0.0.1"
        let updated = try! XCTUnwrap(SSHUseKeychainConfig.updated(text))
        XCTAssertTrue(updated.hasPrefix(text + "\n\n"), "the user's own config stays first, so its values win")
        XCTAssertTrue(updated.hasSuffix(SSHUseKeychainConfig.block + "\n"))
        XCTAssertNil(SSHUseKeychainConfig.updated(updated), "a second run changes nothing")
        let block = SSHUseKeychainConfig.block
        XCTAssertLessThan(
            try! XCTUnwrap(block.range(of: "IgnoreUnknown UseKeychain")).lowerBound,
            try! XCTUnwrap(block.range(of: "UseKeychain yes")).lowerBound,
            "non-Apple ssh must be told to ignore the option before it sees it"
        )
        XCTAssertEqual(SSHUseKeychainConfig.updated(""), block + "\n")
    }

    func testEnsureConfigEditsTheRealFileBehindASymlinkAndKeepsABackup() throws {
        let fm = FileManager.default
        let dotfiles = directory.appendingPathComponent("dotfiles")
        try fm.createDirectory(at: dotfiles, withIntermediateDirectories: true)
        let real = dotfiles.appendingPathComponent("ssh_config")
        try "Host a\n".write(to: real, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o640], ofItemAtPath: real.path)
        let link = directory.appendingPathComponent("config")
        try fm.createSymbolicLink(at: link, withDestinationURL: real)

        let outcome = try SSHUseKeychainConfig.ensure(config: link, now: Date(timeIntervalSince1970: 1_800_000_000))
        guard case .added(let backup?) = outcome else { return XCTFail("\(outcome)") }
        XCTAssertEqual(try String(contentsOf: backup, encoding: .utf8), "Host a\n")
        XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: link.path), real.path, "the symlink must survive")
        XCTAssertTrue(try String(contentsOf: real, encoding: .utf8).contains("UseKeychain yes"))
        XCTAssertEqual(try permissions(real), 0o640)
        XCTAssertEqual(try SSHUseKeychainConfig.ensure(config: link), .alreadyConfigured)
    }

    func testEnsureConfigCreatesAMissingFile() throws {
        let config = directory.appendingPathComponent("config")
        XCTAssertEqual(try SSHUseKeychainConfig.ensure(config: config), .added(backup: nil))
        XCTAssertEqual(try String(contentsOf: config, encoding: .utf8), SSHUseKeychainConfig.block + "\n")
        XCTAssertEqual(try permissions(config), 0o600)
    }
}

/// `KeyManager` with an in-memory store, an in-memory Keychain and a temporary `~/.ssh`.
@MainActor
final class KeyManagerSSHFileTests: XCTestCase {
    private struct Fixture {
        let directory: URL
        let container: ModelContainer // keeps the context alive
        let manager: KeyManager
    }

    private func makeFixture() throws -> Fixture {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen"), "needs /usr/bin/ssh-keygen")
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-km-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let container = try ModelContainer(
            for: Schema([Server.self, SSHKeyRecord.self]),
            configurations: ModelConfiguration(isStoredInMemoryOnly: true)
        )
        let keychain = KeychainStore(service: "test", primary: MemoryBackend())
        let manager = KeyManager(
            context: container.mainContext,
            keychain: keychain,
            pool: SSHConnectionPool(keyProvider: { try keychain.key(id: $0) }),
            exporter: SSHDirectoryExporter(directory: directory, passphrases: MemoryPassphraseStore())
        )
        return Fixture(directory: directory, container: container, manager: manager)
    }

    func testImportFromTheSSHDirectoryLinksTheFile() throws {
        let f = try makeFixture()
        let file = f.directory.appendingPathComponent("id_ed25519")
        try TestKeys.ed25519PEM.write(to: file, atomically: true, encoding: .utf8)
        let record = try f.manager.importKey(from: file, name: "imported", passphrase: nil)
        XCTAssertEqual(record.sshFilePath, file.standardizedFileURL.path)
        XCTAssertEqual(f.manager.sshFileStatus(record), .current(URL(fileURLWithPath: file.standardizedFileURL.path)))
    }

    func testImportFromElsewhereIsNotLinked() throws {
        let f = try makeFixture()
        let elsewhere = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-elsewhere-\(UUID().uuidString)")
        try TestKeys.ed25519PEM.write(to: elsewhere, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: elsewhere) }
        XCTAssertNil(try f.manager.importKey(from: elsewhere, name: "outside", passphrase: nil).sshFilePath)
    }

    func testExportLinksTheRecordAndReportsChanges() async throws {
        let f = try makeFixture()
        let manager = f.manager
        let record = try manager.generate(name: "laptop")
        XCTAssertNil(manager.sshFileStatus(record))
        XCTAssertEqual(manager.suggestedFileName(for: record), "vpsmanager_laptop")

        let summary = try await manager.exportToSSHDirectory(
            record, fileName: manager.suggestedFileName(for: record), passphrase: nil, configureUseKeychain: true
        )
        let file = URL(fileURLWithPath: summary.written.privateKey.path)
        XCTAssertEqual(record.sshFilePath, file.path)
        XCTAssertEqual(manager.sshFileStatus(record), .current(file))
        XCTAssertEqual(summary.config, .added(backup: nil))
        XCTAssertTrue(manager.sshConfigUsesKeychain())

        try KeyMaterial.generateEd25519(comment: "intruder").pem.write(to: file, atomically: true, encoding: .utf8)
        XCTAssertEqual(manager.sshFileStatus(record), .changed(file))
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(manager.sshFileStatus(record), .missing(file))

        try manager.unlinkSSHFile(record)
        XCTAssertNil(manager.sshFileStatus(record))
    }
}
