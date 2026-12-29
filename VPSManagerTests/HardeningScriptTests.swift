import XCTest
@testable import VPSManager

/// A throw-away "server" directory: fake `sshd`, `sudo`, `systemctl` in a bin dir and a temp sshd_config tree.
/// The real hardening script runs against it, so the shell logic is tested without touching /etc/ssh.
final class FakeSSHHost {
    let root: URL
    let bin: URL
    let config: URL
    let dropIns: URL
    let log: URL

    var paths: PasswordAuthHardening.Paths {
        .init(config: config.path, dropInDirectory: dropIns.path)
    }

    init(config text: (FakeSSHHost) -> String) throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-fakehost-\(UUID().uuidString)")
        bin = root.appendingPathComponent("bin")
        config = root.appendingPathComponent("sshd_config")
        dropIns = root.appendingPathComponent("sshd_config.d")
        log = root.appendingPathComponent("calls.log")
        let fm = FileManager.default
        try fm.createDirectory(at: bin, withIntermediateDirectories: true)
        try fm.createDirectory(at: dropIns, withIntermediateDirectories: true)
        try "".write(to: log, atomically: true, encoding: .utf8)
        try install("sudo", """
        #!/bin/sh
        [ "$1" = "-n" ] && shift
        if [ "$FAKE_NO_SUDO" = "1" ]; then exit 1; fi
        exec "$@"
        """)
        try install("systemctl", """
        #!/bin/sh
        echo "systemctl $*" >> "$FAKE_LOG"
        [ "$FAKE_RELOAD_FAIL" = "1" ] && exit 1
        exit 0
        """)
        try install("service", """
        #!/bin/sh
        echo "service $*" >> "$FAKE_LOG"
        exit 1
        """)
        try install("sshd", Self.fakeSSHD)
        try text(self).write(to: config, atomically: true, encoding: .utf8)
    }

    deinit { try? FileManager.default.removeItem(at: root) }

    private func install(_ name: String, _ body: String) throws {
        let url = bin.appendingPathComponent(name)
        try body.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    /// Environment that makes the fake tools active (also usable as sshd `SetEnv`).
    func environment(_ extra: [String: String] = [:]) -> [String: String] {
        var env = [
            "PATH": "\(bin.path):/usr/bin:/bin",
            "FAKE_SSHD_CONFIG": config.path,
            "FAKE_LOG": log.path,
        ]
        env.merge(extra) { $1 }
        return env
    }

    var configText: String { (try? String(contentsOf: config, encoding: .utf8)) ?? "" }
    var calls: String { (try? String(contentsOf: log, encoding: .utf8)) ?? "" }
    var backups: [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? [])
            .filter { $0.hasPrefix("sshd_config.vpsmanager-") }.sorted()
    }
    var dropIn: URL { dropIns.appendingPathComponent("00-vpsmanager.conf") }

    /// Runs a script body like `sh -c` on the server would.
    func run(_ script: String, env: [String: String] = [:]) throws -> (status: Int32, out: String, err: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", script]
        process.environment = environment(env)
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err
        try process.run()
        process.waitUntilExit()
        return (
            process.terminationStatus,
            String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
            String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        )
    }

    /// Minimal model of `sshd -t` / `sshd -T [-C user=…]`: Include expansion, first value wins, Match User/all overrides.
    static let fakeSSHD = #"""
    #!/bin/sh
    case "$1" in
      -t)
        [ "$FAKE_SSHD_T_FAIL" = "1" ] && { echo "line 1: Bad configuration option" >&2; exit 1; }
        exit 0 ;;
    esac
    USER_NAME=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -C) USER_NAME="$(printf '%s' "$2" | tr ',' '\n' | sed -n 's/^user=//p')"; shift ;;
      esac
      shift
    done
    emit() {
      while IFS= read -r line; do
        set -- $line
        key="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
        case "$key" in
          include) shift; for f in "$@"; do [ -f "$f" ] && emit "$f"; done ;;
          *) printf '%s\n' "$line" ;;
        esac
      done < "$1"
    }
    emit "$FAKE_SSHD_CONFIG" | awk -v user="$USER_NAME" -v knows="$FAKE_KNOWS_CHALLENGE" '
      BEGIN { inmatch = 0; ok = 0 }
      { k = tolower($1) }
      k == "" || substr($1, 1, 1) == "#" { next }
      k == "match" {
        inmatch = 1; ok = 0
        if (tolower($2) == "all") ok = 1
        else if (tolower($2) == "user" && $3 == user) ok = 1
        next
      }
      { if (k == "challengeresponseauthentication") k = "kbdinteractiveauthentication" }
      inmatch { if (ok) over[k] = tolower($2); next }
      { if (!(k in glob)) glob[k] = tolower($2) }
      function get(name, dflt) { return (name in over) ? over[name] : ((name in glob) ? glob[name] : dflt) }
      END {
        print "passwordauthentication " get("passwordauthentication", "yes")
        print "kbdinteractiveauthentication " get("kbdinteractiveauthentication", "yes")
        print "permitrootlogin " get("permitrootlogin", "prohibit-password")
        if (knows == "1") print "challengeresponseauthentication " get("kbdinteractiveauthentication", "yes")
      }'
    """#
}

final class HardeningScriptTests: XCTestCase {
    private func standardHost(extra: String = "") throws -> FakeSSHHost {
        try FakeSSHHost { _ in "Port 22\nPasswordAuthentication yes\nUsePAM yes\n\(extra)" }
    }

    private func dropInHost(passwordLine: String = "", matchBlock: String = "") throws -> FakeSSHHost {
        let host = try FakeSSHHost { host in
            "\(passwordLine)Include \(host.dropIns.path)/*.conf\nUsePAM yes\n\(matchBlock)"
        }
        try "PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n"
            .write(to: host.dropIns.appendingPathComponent("50-cloud-init.conf"), atomically: true, encoding: .utf8)
        return host
    }

    private func script(_ host: FakeSSHHost, root: Bool = false) -> String {
        PasswordAuthHardening.scriptBody(options: .init(prohibitRootPassword: root), paths: host.paths)
    }

    func testMainConfigModePrependsDirectivesAndKeepsOriginalInBackup() throws {
        let host = try standardHost()
        let original = host.configText
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertTrue(host.configText.hasPrefix("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"))
        XCTAssertFalse(host.configText.contains("ChallengeResponseAuthentication"), "unknown to this sshd, so not written")
        XCTAssertEqual(host.backups.count, 1)
        let backup = try String(contentsOf: host.root.appendingPathComponent(host.backups[0]), encoding: .utf8)
        XCTAssertEqual(backup, original)
        let report = PasswordAuthHardening.parseReport(result.out)
        XCTAssertEqual(report.mode, "main")
        XCTAssertTrue(report.summary.contains("passwordauthentication=no"))
        XCTAssertTrue(host.calls.contains("systemctl reload ssh"))
    }

    func testChallengeResponseIsWrittenOnlyWhenSshdStillKnowsIt() throws {
        let host = try standardHost()
        let result = try host.run(script(host), env: ["FAKE_KNOWS_CHALLENGE": "1"])
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertTrue(host.configText.contains("ChallengeResponseAuthentication no"))
    }

    func testDropInWinsOverCloudInitFile() throws {
        let host = try dropInHost()
        let main = host.configText
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertEqual(host.configText, main, "the main file stays untouched in drop-in mode")
        XCTAssertTrue(try String(contentsOf: host.dropIn, encoding: .utf8).contains("PasswordAuthentication no"))
        XCTAssertEqual(PasswordAuthHardening.parseReport(result.out).mode, "dropin")
    }

    func testDropInOverriddenByEarlierMainFileValueIsRolledBack() throws {
        let host = try dropInHost(passwordLine: "PasswordAuthentication yes\n")
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertTrue(result.err.contains("passwordauthentication=yes"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: host.dropIn.path), "the drop-in must be removed again")
        XCTAssertFalse(host.calls.contains("reload"), "nothing was applied, so sshd must not be reloaded")
    }

    func testMatchBlockOverrideIsDetectedAndRolledBack() throws {
        let host = try dropInHost(matchBlock: "Match User \(NSUserName())\n    PasswordAuthentication yes\n")
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertFalse(FileManager.default.fileExists(atPath: host.dropIn.path))
    }

    func testMatchBlockForOtherUsersDoesNotBlock() throws {
        let host = try dropInHost(matchBlock: "Match User somebody-else\n    PasswordAuthentication yes\n")
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 0, result.err)
    }

    func testKbdInteractiveStillEnabledFailsTheCheck() throws {
        // PAM prompts for passwords through keyboard-interactive; only "no" on both closes that door.
        let host = try dropInHost(matchBlock: "Match User \(NSUserName())\n    KbdInteractiveAuthentication yes\n")
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertTrue(result.err.contains("kbdinteractiveauthentication=yes"))
    }

    func testInvalidConfigRestoresMainFile() throws {
        let host = try standardHost()
        let original = host.configText
        let result = try host.run(script(host), env: ["FAKE_SSHD_T_FAIL": "1"])
        XCTAssertEqual(result.status, 21)
        XCTAssertEqual(host.configText, original)
    }

    func testReloadFailureRestoresAndReloadsAgain() throws {
        let host = try standardHost()
        let original = host.configText
        let result = try host.run(script(host), env: ["FAKE_RELOAD_FAIL": "1"])
        XCTAssertEqual(result.status, 22)
        XCTAssertEqual(host.configText, original)
    }

    func testNeedsPrivilegesWithoutSudo() throws {
        try XCTSkipIf(getuid() == 0, "running as root")
        let host = try standardHost()
        let original = host.configText
        let result = try host.run(script(host), env: ["FAKE_NO_SUDO": "1"])
        XCTAssertEqual(result.status, 20)
        XCTAssertEqual(host.configText, original)
        XCTAssertTrue(host.backups.isEmpty, "no backup is made before privileges are confirmed")
    }

    func testOnlyThreeNewestBackupsAreKept() throws {
        let host = try standardHost()
        for stamp in ["20200101000000", "20200102000000", "20200103000000", "20200104000000", "20200105000000"] {
            try "old".write(
                to: host.root.appendingPathComponent("sshd_config.vpsmanager-\(stamp).bak"),
                atomically: true, encoding: .utf8
            )
        }
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertEqual(host.backups.count, PasswordAuthHardening.backupsToKeep)
        XCTAssertFalse(host.backups.contains("sshd_config.vpsmanager-20200101000000.bak"))
        XCTAssertTrue(host.backups.contains("sshd_config.vpsmanager-20200105000000.bak"))
        XCTAssertTrue(host.backups.contains { !$0.contains("2020") }, "the fresh backup must survive")
    }

    func testPermitRootLoginOptionIsOptional() throws {
        let off = try standardHost()
        XCTAssertEqual(try off.run(script(off)).status, 0)
        XCTAssertFalse(off.configText.contains("PermitRootLogin"))

        let on = try standardHost()
        let result = try on.run(script(on, root: true))
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertTrue(on.configText.contains("PermitRootLogin prohibit-password"))
        XCTAssertTrue(result.out.contains("permitrootlogin=prohibit-password"))
    }

    func testPermitRootLoginOverriddenByMatchIsRolledBack() throws {
        let host = try dropInHost(matchBlock: "Match User \(NSUserName())\n    PermitRootLogin yes\n")
        let result = try host.run(script(host, root: true))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertTrue(result.err.contains("permitrootlogin=yes"))
    }

    // MARK: Repeated runs: rollback must bring back the earlier drop-in, not delete it

    /// A host where an earlier run already disabled passwords through `00-vpsmanager.conf`.
    private func hardenedDropInHost(extraDropIn: (name: String, text: String)? = nil) throws -> FakeSSHHost {
        let host = try dropInHost()
        try "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            .write(to: host.dropIn, atomically: true, encoding: .utf8)
        if let extraDropIn {
            try extraDropIn.text.write(
                to: host.dropIns.appendingPathComponent(extraDropIn.name), atomically: true, encoding: .utf8
            )
        }
        return host
    }

    private func effectivePasswordAuthentication(_ host: FakeSSHHost) throws -> String? {
        let out = try host.run("sshd -T").out
        return out.split(separator: "\n").first { $0.hasPrefix("passwordauthentication ") }
            .map { String($0.dropFirst("passwordauthentication ".count)) }
    }

    func testFakeSSHDExpandsEveryFileOfAnInclude() throws {
        // Guards the test double itself: an Include glob must bring in all matching files, in order.
        let host = try dropInHost()
        try "PermitRootLogin yes\n".write(
            to: host.dropIns.appendingPathComponent("00-aa.conf"), atomically: true, encoding: .utf8
        )
        let out = try host.run("sshd -T").out
        XCTAssertTrue(out.contains("permitrootlogin yes"))
        XCTAssertTrue(out.contains("passwordauthentication yes"), "50-cloud-init.conf must be read as well")
    }

    func testRolledBackSecondRunRestoresTheEarlierDropIn() throws {
        // The scenario from the review: passwords are already off; a second run (with PermitRootLogin) is
        // overridden by an earlier file and rolled back. Passwords must stay off.
        let host = try hardenedDropInHost(extraDropIn: ("00-aa-cloud.conf", "PermitRootLogin yes\n"))
        let before = try String(contentsOf: host.dropIn, encoding: .utf8)
        XCTAssertEqual(try effectivePasswordAuthentication(host), "no")

        let result = try host.run(script(host, root: true))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertEqual(try String(contentsOf: host.dropIn, encoding: .utf8), before, "the earlier drop-in must come back")
        XCTAssertEqual(try effectivePasswordAuthentication(host), "no")
        XCTAssertFalse(host.calls.contains("reload"))

        let failure = PasswordAuthHardening.parseEffectiveFailure(result.err)
        XCTAssertEqual(failure, .effectiveNotDisabled(" permitrootlogin=yes", passwordWasDisabled: true))
        XCTAssertTrue(failure.errorDescription?.contains("отключён") == true)
    }

    func testFirstRunRollbackStillRemovesItsOwnDropIn() throws {
        let host = try dropInHost()
        try "PasswordAuthentication yes\n".write(
            to: host.dropIns.appendingPathComponent("00-aa.conf"), atomically: true, encoding: .utf8
        )
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 23, result.err)
        XCTAssertFalse(FileManager.default.fileExists(atPath: host.dropIn.path))
        XCTAssertEqual(PasswordAuthHardening.parseEffectiveFailure(result.err),
                       .effectiveNotDisabled("passwordauthentication=yes", passwordWasDisabled: false))
    }

    func testReloadFailureOnSecondRunRestoresTheEarlierDropIn() throws {
        let host = try hardenedDropInHost()
        let before = try String(contentsOf: host.dropIn, encoding: .utf8)
        let result = try host.run(script(host, root: true), env: ["FAKE_RELOAD_FAIL": "1"])
        XCTAssertEqual(result.status, 22)
        XCTAssertEqual(try String(contentsOf: host.dropIn, encoding: .utf8), before)
    }

    func testSecondRunReportsDropInBackupOutsideTheDropInDirectory() throws {
        let host = try hardenedDropInHost()
        let result = try host.run(script(host, root: true))
        XCTAssertEqual(result.status, 0, result.err)
        let report = PasswordAuthHardening.parseReport(result.out)
        XCTAssertEqual(report.previousPasswordAuthentication, "no")
        let dropinBackup = try XCTUnwrap(report.dropinBackup)
        XCTAssertTrue(dropinBackup.hasPrefix(host.config.path + ".vpsmanager-dropin-"), dropinBackup)
        XCTAssertEqual(
            try String(contentsOf: URL(fileURLWithPath: dropinBackup), encoding: .utf8),
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        )
        XCTAssertFalse(
            (try FileManager.default.contentsOfDirectory(atPath: host.dropIns.path)).contains { $0.hasSuffix(".bak") },
            "backups must not live where Include could pick them up"
        )
    }

    func testFirstRunReportsNoDropInBackup() throws {
        let host = try dropInHost()
        let result = try host.run(script(host))
        XCTAssertEqual(result.status, 0, result.err)
        XCTAssertEqual(PasswordAuthHardening.parseReport(result.out).dropinBackup, "none")
    }

    func testRestoreScriptPutsTheEarlierDropInBack() throws {
        let host = try hardenedDropInHost()
        let before = try String(contentsOf: host.dropIn, encoding: .utf8)
        let run = try host.run(script(host, root: true))
        XCTAssertEqual(run.status, 0, run.err)
        let report = PasswordAuthHardening.parseReport(run.out)
        XCTAssertNotEqual(try String(contentsOf: host.dropIn, encoding: .utf8), before, "the run changed the drop-in")

        let restore = try XCTUnwrap(PasswordAuthHardening.restoreScript(
            backup: try XCTUnwrap(report.backup), mode: "dropin", dropinBackup: report.dropinBackup, paths: host.paths
        ))
        // `restore` is wrapped for `sh -c`; run it through the shell the same way the server would.
        let restored = try host.run(restore)
        XCTAssertEqual(restored.status, 0, restored.err)
        XCTAssertEqual(try String(contentsOf: host.dropIn, encoding: .utf8), before)
    }

    func testRestoreScriptWithoutEarlierDropInRemovesIt() throws {
        let host = try dropInHost()
        let run = try host.run(script(host))
        XCTAssertEqual(run.status, 0, run.err)
        let report = PasswordAuthHardening.parseReport(run.out)
        let restore = try XCTUnwrap(PasswordAuthHardening.restoreScript(
            backup: try XCTUnwrap(report.backup), mode: "dropin", dropinBackup: report.dropinBackup, paths: host.paths
        ))
        XCTAssertEqual(try host.run(restore).status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: host.dropIn.path))
    }

    func testRestoreScriptRejectsForeignDropInBackups() {
        let paths = PasswordAuthHardening.Paths()
        let backup = "/etc/ssh/sshd_config.vpsmanager-20240101000000.bak"
        XCTAssertNil(PasswordAuthHardening.restoreScript(
            backup: backup, mode: "dropin", dropinBackup: "/etc/shadow", paths: paths
        ))
        XCTAssertNil(PasswordAuthHardening.restoreScript(
            backup: backup, mode: "main", dropinBackup: "/etc/ssh/sshd_config.vpsmanager-dropin-1.bak", paths: paths
        ), "a drop-in backup makes no sense in main mode")
        XCTAssertNil(PasswordAuthHardening.restoreScript(
            backup: "/etc/ssh/sshd_config.vpsmanager-dropin-1.bak", mode: "main", paths: paths
        ), "the main-file backup must not be a drop-in backup")
        XCTAssertNotNil(PasswordAuthHardening.restoreScript(
            backup: backup, mode: "dropin", dropinBackup: "none", paths: paths
        ))
        XCTAssertNotNil(PasswordAuthHardening.restoreScript(
            backup: backup, mode: "dropin", dropinBackup: "/etc/ssh/sshd_config.vpsmanager-dropin-20240101000000.bak", paths: paths
        ))
    }

    func testRestoreScriptRejectsForeignPaths() {
        let paths = PasswordAuthHardening.Paths()
        XCTAssertNil(PasswordAuthHardening.restoreScript(backup: "/etc/passwd", mode: "main", paths: paths))
        XCTAssertNil(PasswordAuthHardening.restoreScript(
            backup: "/etc/ssh/sshd_config.vpsmanager-1.bak; rm -rf /", mode: "main", paths: paths
        ))
        XCTAssertNil(PasswordAuthHardening.restoreScript(
            backup: "/etc/ssh/sshd_config.vpsmanager-1.bak", mode: "weird", paths: paths
        ))
        XCTAssertNotNil(PasswordAuthHardening.restoreScript(
            backup: "/etc/ssh/sshd_config.vpsmanager-20240101000000.bak", mode: "dropin", paths: paths
        ))
    }
}

/// End to end through a real SSH session: probe connection, rollback via the original connection.
final class HardeningFlowTests: XCTestCase {
    private func makePool(keys: @escaping @Sendable (Int) -> String) -> SSHConnectionPool {
        let calls = Box<Int>(0)
        return SSHConnectionPool(
            keyProvider: { _ in
                calls.value += 1
                return KeyMaterial(pem: keys(calls.value))
            },
            prompter: nil
        )
    }

    private func server(port: Int, hostKey: String) -> ServerConfig {
        ServerConfig(
            id: UUID(), name: "local", host: "127.0.0.1", port: port, username: NSUserName(),
            keyID: UUID(), hostKey: hostKey, monitoringEnabled: false, monitoringInterval: 10
        )
    }

    /// A valid OpenSSH key that the test server does not authorize.
    private static func freshPrivateKey() throws -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-stranger-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let keygen = Process()
        keygen.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        keygen.arguments = ["-q", "-t", "ed25519", "-N", "", "-f", dir.appendingPathComponent("k").path]
        try keygen.run()
        keygen.waitUntilExit()
        return try String(contentsOf: dir.appendingPathComponent("k"), encoding: .utf8)
    }

    private func sshd(for host: FakeSSHHost) throws -> LocalSSHD {
        let setEnv = host.environment().map { "\($0.key)=\($0.value)" }.joined(separator: " ")
        return try LocalSSHD(authorizedKeys: [TestKeys.ed25519Line], extraConfig: "SetEnv \(setEnv)")
    }

    func testSuccessfulHardeningKeepsConfigAndReportsBackup() async throws {
        let host = try FakeSSHHost { _ in "PasswordAuthentication yes\n" }
        let sshd = try sshd(for: host)
        defer { sshd.stop() }
        let pool = makePool { _ in TestKeys.ed25519PEM }
        let server = server(port: sshd.port, hostKey: try sshd.hostKeyLine)

        let report = try await PasswordAuthHardening.disable(on: server, using: pool, paths: host.paths)
        XCTAssertTrue(report.contains("passwordauthentication=no"), report)
        XCTAssertTrue(host.configText.hasPrefix("PasswordAuthentication no"))
        await pool.disconnectAll()
    }

    func testFailedProbeRestoresConfigThroughTheOriginalConnection() async throws {
        let host = try FakeSSHHost { _ in "PasswordAuthentication yes\n" }
        let original = host.configText
        let sshd = try sshd(for: host)
        defer { sshd.stop() }
        // Call 1 builds the regular connection with the right key; every later call (the probe) gets a stranger's key.
        let stranger = try Self.freshPrivateKey()
        let pool = makePool { $0 == 1 ? TestKeys.ed25519PEM : stranger }
        let server = server(port: sshd.port, hostKey: try sshd.hostKeyLine)

        do {
            _ = try await PasswordAuthHardening.disable(on: server, using: pool, paths: host.paths)
            XCTFail("expected a rollback")
        } catch let error as PasswordAuthHardening.Failure {
            XCTAssertEqual(error, .lockedOutRestored(passwordWasDisabled: false))
        }
        XCTAssertEqual(host.configText, original, "the configuration must be back as it was")
        await pool.disconnectAll()
    }
}
