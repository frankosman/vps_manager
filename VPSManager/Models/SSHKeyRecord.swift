import Foundation
import SwiftData

/// Metadata about an SSH key. The private part lives only in the Keychain (account = `id`).
@Model
final class SSHKeyRecord {
    @Attribute(.unique) var id: UUID
    var name: String
    /// OpenSSH key type, e.g. `ssh-ed25519` or `ssh-rsa`.
    var type: String
    /// Public key as an `authorized_keys` line.
    var publicKey: String
    /// `SHA256:...` fingerprint.
    var fingerprint: String
    var createdAt: Date
    /// Servers (`Server.id`) this key has been installed on by the app.
    var installedOn: [UUID]
    /// Absolute path of the private key file in `~/.ssh` that mirrors this key (exported by the app or imported
    /// from there). A rotation that retires this key rewrites that file with the new one, so plain `ssh` keeps working.
    var sshFilePath: String?

    init(
        id: UUID = UUID(),
        name: String,
        type: String,
        publicKey: String,
        fingerprint: String,
        createdAt: Date = .now,
        installedOn: [UUID] = [],
        sshFilePath: String? = nil
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.publicKey = publicKey
        self.fingerprint = fingerprint
        self.createdAt = createdAt
        self.installedOn = installedOn
        self.sshFilePath = sshFilePath
    }

    var typeLabel: String {
        switch type {
        case "ssh-ed25519": "ed25519"
        case "ssh-rsa": "RSA"
        case "ecdsa-sha2-nistp256": "ECDSA P-256"
        case "ecdsa-sha2-nistp384": "ECDSA P-384"
        case "ecdsa-sha2-nistp521": "ECDSA P-521"
        default: type
        }
    }
}
