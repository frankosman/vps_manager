import XCTest
@testable import VPSManager

final class ChainLogicTests: XCTestCase {
    func testRuleInputMirrorsServerNormalization() {
        XCTAssertEqual(RuleInput.normalize(" *.Yandex.RU. ", match: .domainSuffix), "yandex.ru")
        XCTAssertEqual(RuleInput.normalize(".ru", match: .domainSuffix), "ru")
        XCTAssertNil(RuleInput.normalize("evil.com,REJECT", match: .domainSuffix))
        XCTAssertNil(RuleInput.normalize("пример.рф", match: .domain))
        XCTAssertNil(RuleInput.normalize("-a.com", match: .domain))
        XCTAssertEqual(RuleInput.normalize("203.0.113.0/24", match: .ipCIDR), "203.0.113.0/24")
        XCTAssertEqual(RuleInput.normalize("2001:db8::/32", match: .ipCIDR), "2001:db8::/32")
        XCTAssertNil(RuleInput.normalize("1.2.3.0/33", match: .ipCIDR))
        XCTAssertNil(RuleInput.normalize("1.2.3/24", match: .ipCIDR))
    }

    func testSurgeSnippetExcludesTheAppAndIngress() {
        let ip = SurgeSnippet.text(port: 1080, ingressHost: "198.51.100.7")
        XCTAssertTrue(ip.contains("PROCESS-NAME,VPSManager,DIRECT"))
        XCTAssertTrue(ip.contains("IP-CIDR,198.51.100.7/32,DIRECT,no-resolve"))
        XCTAssertTrue(ip.contains("socks5, 127.0.0.1, 1080"))
        XCTAssertTrue(SurgeSnippet.text(port: 1080, ingressHost: "in.example.net").contains("DOMAIN,in.example.net,DIRECT"))
    }

    func testServerArchFromUname() {
        XCTAssertEqual(ServerArch(uname: "x86_64\n"), .amd64)
        XCTAssertEqual(ServerArch(uname: "aarch64"), .arm64)
        XCTAssertNil(ServerArch(uname: "armv7l"))
    }

    func testMihomoAssetNames() {
        let release = MihomoPin.Release(tag: "v1.2.3", assets: [
            .init(name: "mihomo-linux-amd64-v1.2.3.gz", url: URL(string: "https://x/a")!, sha256: nil),
            .init(name: "mihomo-linux-amd64-compatible-v1.2.3.gz", url: URL(string: "https://x/b")!, sha256: "ab"),
            .init(name: "mihomo-linux-arm64-v1.2.3.gz", url: URL(string: "https://x/c")!, sha256: "cd"),
        ])
        XCTAssertEqual(release.asset(for: .amd64)?.name, "mihomo-linux-amd64-compatible-v1.2.3.gz")
        XCTAssertEqual(release.asset(for: .arm64)?.sha256, "cd")
    }

    func testBundleManifestDecodes() throws {
        let json = #"{"rulesd":"v1","api":1,"files":{"amd64":{"file":"rulesd_linux_amd64","sha256":"aa","size":1}}}"#
        let manifest = try JSONDecoder().decode(ComponentStore.BundleManifest.self, from: Data(json.utf8))
        XCTAssertEqual(manifest.files["amd64"]?.file, "rulesd_linux_amd64")
    }
}
