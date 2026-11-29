import XCTest
@testable import VPSManager

/// Decodes every golden response of rulesd (server/internal/cli/testdata) with the app's types.
/// The Go tests produce these files, so a contract change on either side breaks one of the two test suites.
final class RulesdContractTests: XCTestCase {
    private static let testdata = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("server/internal/cli/testdata")

    private func result(_ name: String, exitCode: Int = 0) throws -> ExecResult {
        let url = Self.testdata.appendingPathComponent("\(name).golden.json")
        let text = try String(contentsOf: url, encoding: .utf8)
        return ExecResult(stdout: text, stderr: "", exitCode: exitCode, duration: 0)
    }

    private func decode<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
        try RulesdClient.decode(type, from: result(name))
    }

    func testVersion() throws {
        let installed = try decode(RulesdVersion.self, "version_installed")
        XCTAssertEqual(installed.api, RulesdClient.supportedAPI)
        XCTAssertTrue(installed.installed)
        XCTAssertEqual(installed.role, "ingress")
        XCTAssertFalse(try decode(RulesdVersion.self, "version_not_installed").installed)
    }

    func testRulesAndNode() throws {
        let rules = try decode(RulesSet.self, "rules_show")
        XCTAssertEqual(rules.default, "egress")
        XCTAssertEqual(rules.rules.map(\.match), [.domainSuffix, .ipCIDR])
        XCTAssertTrue(try decode(RevisionChange.self, "rules_replace").changed)

        let node = try decode(NodeDescription.self, "node_show")
        XCTAssertEqual(node.socksPort, 1080)
        XCTAssertEqual(node.targets, ["direct", "egress"])
        XCTAssertTrue(try decode(RevisionChange.self, "node_set").changed)
    }

    func testRouteDiffApplyHistory() throws {
        let route = try decode(RouteResult.self, "route_ip")
        XCTAssertEqual(route.match?.index, 1)
        XCTAssertEqual(route.resolved, "egress")

        let pending = try decode(RulesDiff.self, "diff_pending")
        XCTAssertTrue(pending.pending)
        XCTAssertEqual(pending.default?.to, "direct")
        XCTAssertEqual(pending.added.first?.value, "new.example.org")
        XCTAssertFalse(try decode(RulesDiff.self, "diff_clean").pending)
        XCTAssertNil(try decode(RulesDiff.self, "diff_clean").default)
        XCTAssertTrue(try decode(RulesDiff.self, "diff_never_applied").nodeChanged)

        XCTAssertTrue(try decode(ApplyResult.self, "apply").changed)
        XCTAssertNotNil(try decode(ApplyResult.self, "rollback").restoredID)
        XCTAssertEqual(try decode(HistoryList.self, "history").entries.first?.applied, true)
    }

    func testInstallAndLinks() throws {
        let install = try decode(InstallResult.self, "install_ingress")
        XCTAssertTrue(install.changed)
        XCTAssertFalse(try decode(InstallResult.self, "install_again").changed)
        XCTAssertTrue(try decode(UninstallResult.self, "uninstall").changed)

        let auth = try decode(LinkAuthorization.self, "link_authorize")
        XCTAssertEqual(auth.user, "selfvpn-link")
        XCTAssertNotNil(auth.hostKey)
        let added = try decode(LinkAdded.self, "link_add")
        XCTAssertEqual(added.group, "egress")
        XCTAssertTrue(added.listening)
        XCTAssertEqual(try decode(LinkRemoved.self, "link_remove").removedGroups, ["egress"])
    }

    func testDoctor() throws {
        XCTAssertTrue(try decode(DoctorReport.self, "doctor").ok)
        XCTAssertFalse(try decode(DoctorReport.self, "doctor_not_installed").ok)
    }

    func testErrorsBecomeRulesdError() throws {
        for (name, code) in [
            ("error_not_installed", "not_installed"),
            ("error_validation", "validation"),
            ("error_mihomo_check_failed", "mihomo_check_failed"),
        ] {
            XCTAssertThrowsError(try RulesdClient.decode(RulesSet.self, from: result(name, exitCode: 1))) { error in
                XCTAssertEqual((error as? RulesdError)?.code, code, name)
            }
        }
    }

    func testSudoPasswordPromptIsExplained() {
        let output = ExecResult(stdout: "", stderr: "sudo: a password is required", exitCode: 1, duration: 0)
        XCTAssertThrowsError(try RulesdClient.decode(RulesSet.self, from: output)) { error in
            XCTAssertTrue(error.localizedDescription.contains("sudo -n"))
        }
    }

    func testCommandQuotesEveryArgument() {
        let command = RulesdClient.command(["route", "a'b.example"])
        XCTAssertTrue(command.contains("'/usr/local/bin/rulesd' 'route' 'a'\\''b.example' '--json'"), command)
        XCTAssertTrue(command.contains("sudo -n"))
    }
}
