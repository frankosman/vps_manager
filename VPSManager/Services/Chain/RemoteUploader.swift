@preconcurrency import Citadel
import Foundation
import NIOCore

enum UploadError: LocalizedError {
    case sftpUnavailable(String)
    case writeFailed(String)
    case remote(String)

    var errorDescription: String? {
        switch self {
        case .sftpUnavailable(let detail):
            "SFTP недоступен на сервере (нужна подсистема sftp в sshd_config): \(detail)"
        case .writeFailed(let detail):
            "Не удалось записать файл по SFTP: \(detail)"
        case .remote(let detail):
            "Команда на сервере не удалась: \(detail)"
        }
    }
}

/// Uploads files to a server over SFTP into a private staging directory in the user's home.
///
/// The home directory is used instead of `/tmp` because `/tmp` is often mounted `noexec`, and the staged `rulesd`
/// has to run from there once (`rulesd install --release-dir …`). The directory is created with mode 0700 and
/// removed by `cleanup` when the install is done.
struct RemoteUploader: Sendable {
    let pool: SSHConnectionPool

    /// SFTP writes of this size are accepted by every common server (OpenSSH allows up to 256 KiB).
    static let chunkSize = 64 * 1024
    /// Writes in flight at once: hides round-trip latency without flooding the channel.
    static let window = 4

    /// Creates `~/.cache/vpsmanager-upload/<uuid>` (0700) and returns its absolute path.
    func makeStagingDirectory(on server: ServerConfig) async throws -> String {
        let id = UUID().uuidString.lowercased()
        let script = """
        set -e
        umask 077
        d="$HOME/.cache/vpsmanager-upload/\(id)"
        mkdir -p "$d"
        chmod 700 "$d"
        printf '%s' "$d"
        """
        let result = try await pool.run(script, on: server, timeout: 20)
        let path = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard result.succeeded, path.hasPrefix("/") else {
            throw UploadError.remote(result.combinedOutput)
        }
        return path
    }

    /// Writes `data` to `remotePath` (truncating), then sets the mode with `chmod`.
    /// `progress` receives the fraction written, from 0 to 1.
    func upload(
        _ data: Data,
        to remotePath: String,
        mode: String = "0755",
        on server: ServerConfig,
        progress: @escaping @Sendable (Double) -> Void = { _ in }
    ) async throws {
        let connection = try await pool.connection(for: server)
        try await connection.sftpWrite(data, to: remotePath, progress: progress)
        let chmod = try await pool.run("chmod \(mode) \(shellQuote(remotePath))", on: server, timeout: 20)
        guard chmod.succeeded else { throw UploadError.remote(chmod.combinedOutput) }
    }

    /// `sha256sum` of a remote file, or nil when the file does not exist.
    func remoteSHA256(_ remotePath: String, on server: ServerConfig) async throws -> String? {
        let q = shellQuote(remotePath)
        let result = try await pool.run("[ -f \(q) ] && sha256sum \(q) | cut -d' ' -f1 || true", on: server, timeout: 60)
        let value = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.count == 64 ? value : nil
    }

    func cleanup(_ stagingDirectory: String, on server: ServerConfig) async {
        // Only ever remove our own staging directories.
        guard stagingDirectory.contains("/.cache/vpsmanager-upload/") else { return }
        _ = try? await pool.run("rm -rf \(shellQuote(stagingDirectory))", on: server, timeout: 30)
    }
}

extension SSHConnection {
    /// Writes a whole file over SFTP with a small window of concurrent chunk writes.
    func sftpWrite(_ data: Data, to remotePath: String, progress: @escaping @Sendable (Double) -> Void) async throws {
        let sftp: SFTPClient
        do {
            sftp = try await client.openSFTP()
        } catch {
            throw UploadError.sftpUnavailable(describe(error))
        }
        do {
            let file = try await sftp.openFile(filePath: remotePath, flags: [.write, .create, .truncate])
            do {
                try await Self.writeChunks(data, to: file, progress: progress)
                try await file.close()
            } catch {
                try? await file.close()
                throw error
            }
            try await sftp.close()
        } catch let error as UploadError {
            try? await sftp.close()
            throw error
        } catch {
            try? await sftp.close()
            throw UploadError.writeFailed(describe(error))
        }
    }

    private static func writeChunks(_ data: Data, to file: SFTPFile, progress: @escaping @Sendable (Double) -> Void) async throws {
        let handle = SFTPFileHandle(file: file)
        let total = data.count
        guard total > 0 else {
            progress(1)
            return
        }
        let offsets = Array(stride(from: 0, to: total, by: RemoteUploader.chunkSize))
        var written = 0
        var next = 0
        try await withThrowingTaskGroup(of: Int.self) { group in
            func enqueue(_ index: Int) {
                let start = offsets[index]
                let end = min(start + RemoteUploader.chunkSize, total)
                let chunk = data.subdata(in: start..<end)
                group.addTask {
                    try await handle.file.write(ByteBuffer(bytes: chunk), at: UInt64(start))
                    return chunk.count
                }
            }
            while next < min(RemoteUploader.window, offsets.count) {
                enqueue(next)
                next += 1
            }
            while let done = try await group.next() {
                written += done
                progress(Double(written) / Double(total))
                if next < offsets.count {
                    enqueue(next)
                    next += 1
                }
            }
        }
    }
}

/// `SFTPFile` (Citadel) is not declared `Sendable`. Each write is an independent request with its own id and offset,
/// matched to its reply by the client, so concurrent writes to different offsets of one handle are safe.
private struct SFTPFileHandle: @unchecked Sendable {
    let file: SFTPFile
}
