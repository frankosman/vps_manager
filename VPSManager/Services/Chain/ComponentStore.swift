import CryptoKit
import Foundation

enum ServerArch: String, Sendable, CaseIterable {
    case amd64
    case arm64

    /// From `uname -m`.
    init?(uname: String) {
        switch uname.trimmingCharacters(in: .whitespacesAndNewlines) {
        case "x86_64", "amd64": self = .amd64
        case "aarch64", "arm64": self = .arm64
        default: return nil
        }
    }
}

enum ComponentError: LocalizedError, Equatable {
    case rulesdNotBundled
    case unsupportedArch(String)
    case checksumMismatch(String)
    case noDigest(String)
    case download(String)

    var errorDescription: String? {
        switch self {
        case .rulesdNotBundled:
            "В эту сборку не встроен rulesd. Соберите приложение через `make build` (нужен Go: brew install go)."
        case .unsupportedArch(let arch):
            "Архитектура сервера «\(arch)» не поддерживается (нужна x86_64 или aarch64)"
        case .checksumMismatch(let name):
            "Контрольная сумма \(name) не совпала — файл не будет загружен на сервер"
        case .noDigest(let name):
            "Для \(name) не удалось получить контрольную сумму; загрузка отменена"
        case .download(let detail):
            "Не удалось скачать mihomo: \(detail)"
        }
    }
}

/// A binary ready to upload: bytes already verified against a known SHA-256.
struct VerifiedBinary: Sendable {
    let name: String
    let version: String
    let data: Data
    /// mihomo comes gzip-compressed and is unpacked on the server (`gunzip`), which saves upload time.
    let gzipped: Bool
}

/// Where server binaries come from.
///
/// - `rulesd` is built from this repository by `make server` and shipped inside the app bundle
///   (`ServerBinaries/manifest.json` lists the SHA-256 of each architecture).
/// - `mihomo` (GPL-3.0) is not redistributed with the app: it is downloaded on the Mac from the official GitHub
///   release, checked against `MihomoPin` (or, when no pin is set, against the digest GitHub publishes for the
///   asset) and cached in Application Support. Servers never need access to GitHub.
struct ComponentStore: Sendable {
    struct BundleManifest: Decodable, Sendable {
        struct File: Decodable, Sendable {
            let file: String
            let sha256: String
        }

        let rulesd: String
        let api: Int
        let files: [String: File]
    }

    var bundle: Bundle = .main
    var cacheRoot: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("VPSManager/components", isDirectory: true)
    var session: URLSession = .shared

    // MARK: rulesd

    var bundledServerDirectory: URL? {
        bundle.resourceURL?.appendingPathComponent("ServerBinaries", isDirectory: true)
    }

    func bundledManifest() throws -> BundleManifest {
        guard let dir = bundledServerDirectory,
              let data = try? Data(contentsOf: dir.appendingPathComponent("manifest.json"))
        else { throw ComponentError.rulesdNotBundled }
        return try JSONDecoder().decode(BundleManifest.self, from: data)
    }

    func rulesd(for arch: ServerArch) throws -> VerifiedBinary {
        let manifest = try bundledManifest()
        guard let entry = manifest.files[arch.rawValue], let dir = bundledServerDirectory,
              let data = try? Data(contentsOf: dir.appendingPathComponent(entry.file))
        else { throw ComponentError.rulesdNotBundled }
        guard Self.sha256(data) == entry.sha256.lowercased() else { throw ComponentError.checksumMismatch("rulesd") }
        return VerifiedBinary(name: "rulesd", version: manifest.rulesd, data: data, gzipped: false)
    }

    // MARK: mihomo

    func mihomo(for arch: ServerArch) async throws -> VerifiedBinary {
        let release = try await MihomoPin.release(session: session)
        guard let asset = release.asset(for: arch) else {
            throw ComponentError.download("в релизе \(release.tag) нет файла для \(arch.rawValue)")
        }
        let expected = try MihomoPin.sha256(for: arch, tag: release.tag) ?? asset.sha256
        guard let expected else { throw ComponentError.noDigest(asset.name) }

        let cached = cacheRoot.appendingPathComponent("mihomo/\(release.tag)/\(asset.name)")
        if let data = try? Data(contentsOf: cached), Self.sha256(data) == expected {
            return VerifiedBinary(name: "mihomo", version: release.tag, data: data, gzipped: true)
        }

        let data: Data
        do {
            let (body, response) = try await session.data(from: asset.url)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                throw ComponentError.download("HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
            }
            data = body
        } catch let error as ComponentError {
            throw error
        } catch {
            throw ComponentError.download(describe(error))
        }
        guard Self.sha256(data) == expected else { throw ComponentError.checksumMismatch(asset.name) }
        try? FileManager.default.createDirectory(at: cached.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: cached, options: .atomic)
        return VerifiedBinary(name: "mihomo", version: release.tag, data: data, gzipped: true)
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

/// Which mihomo release the app installs.
///
/// `tag` and `sha256` pin an exact build (preferred; update them with `scripts/pin_mihomo.py`). While they are
/// empty, the latest release is used and verified against the SHA-256 digest GitHub publishes for each asset.
enum MihomoPin {
    static let tag: String? = nil
    static let sha256ByArch: [ServerArch: String] = [:]

    struct Release: Sendable {
        struct Asset: Sendable {
            let name: String
            let url: URL
            let sha256: String?
        }

        let tag: String
        let assets: [Asset]

        /// `amd64-compatible` runs on every x86_64 CPU (the plain amd64 build needs newer instruction sets).
        func asset(for arch: ServerArch) -> Asset? {
            let wanted = switch arch {
            case .amd64: "mihomo-linux-amd64-compatible-\(tag).gz"
            case .arm64: "mihomo-linux-arm64-\(tag).gz"
            }
            return assets.first { $0.name == wanted }
        }
    }

    private struct APIRelease: Decodable {
        struct Asset: Decodable {
            let name: String
            let browser_download_url: URL
            let digest: String?
        }

        let tag_name: String
        let assets: [Asset]
    }

    static func sha256(for arch: ServerArch, tag releaseTag: String) throws -> String? {
        guard let tag, tag == releaseTag else { return nil }
        return sha256ByArch[arch]
    }

    static func release(session: URLSession) async throws -> Release {
        let path = tag.map { "tags/\($0)" } ?? "latest"
        guard let url = URL(string: "https://api.github.com/repos/MetaCubeX/mihomo/releases/\(path)") else {
            throw ComponentError.download("неверный адрес релиза")
        }
        var request = URLRequest(url: url)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 30
        let decoded: APIRelease
        do {
            let (data, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                throw ComponentError.download("GitHub API: HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
            }
            decoded = try JSONDecoder().decode(APIRelease.self, from: data)
        } catch let error as ComponentError {
            throw error
        } catch {
            throw ComponentError.download(describe(error))
        }
        return Release(
            tag: decoded.tag_name,
            assets: decoded.assets.map { asset in
                // GitHub publishes digests as "sha256:<hex>".
                let digest = asset.digest.flatMap { $0.hasPrefix("sha256:") ? String($0.dropFirst(7)).lowercased() : nil }
                return Release.Asset(name: asset.name, url: asset.browser_download_url, sha256: digest)
            }
        )
    }
}
