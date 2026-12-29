@preconcurrency import Citadel
import Foundation
import NIOCore
@preconcurrency import NIOSSH

// Login through ssh-agent: the private key never leaves the agent, which signs the authentication payload.
//
// NIOSSH (the Citadel fork) lets us plug in a key via `NIOSSHPrivateKey(custom:)`. The wire names come from static
// properties of the key, signature and public key types, so each algorithm needs its own type; a `Kind` generic
// parameter supplies the name. Nothing has to be registered globally: registration is only used for *reading* keys and
// signatures received from the peer, and a client key is only ever written.
//
// Limits: RSA identities are not supported (the agent would need `rsa-sha2-*` flags and NIOSSH's RSA path is the
// SHA-1 one), nor are FIDO (`sk-*`) keys. `signature(for:)` is synchronous and runs on a NIO event loop, so the call
// to the agent blocks that loop while it works (milliseconds for a plain agent, up to the timeout when an agent such
// as Secretive waits for Touch ID).

protocol AgentKeyKind: Sendable {
    static var name: String { get }
}

enum AgentEd25519: AgentKeyKind { static let name = "ssh-ed25519" }
enum AgentECDSAP256: AgentKeyKind { static let name = "ecdsa-sha2-nistp256" }
enum AgentECDSAP384: AgentKeyKind { static let name = "ecdsa-sha2-nistp384" }
enum AgentECDSAP521: AgentKeyKind { static let name = "ecdsa-sha2-nistp521" }

private struct AgentWireError: Error {}

/// Public key as it appears after the type string in the agent's blob.
struct AgentPublicKey<Kind: AgentKeyKind>: NIOSSHPublicKeyProtocol {
    static var publicKeyPrefix: String { Kind.name }
    let body: Data

    var rawRepresentation: Data { body }

    func isValidSignature<D: DataProtocol>(_ signature: NIOSSHSignatureProtocol, for data: D) -> Bool {
        false // never used: only the server verifies client signatures
    }

    func write(to buffer: inout ByteBuffer) -> Int { buffer.writeBytes(body) }

    static func read(from buffer: inout ByteBuffer) throws -> Self { throw AgentWireError() }
}

/// The signature payload (without the algorithm name, which NIOSSH writes itself).
struct AgentSignature<Kind: AgentKeyKind>: NIOSSHSignatureProtocol {
    static var signaturePrefix: String { Kind.name }
    let payload: Data

    var rawRepresentation: Data { payload }

    func write(to buffer: inout ByteBuffer) -> Int {
        buffer.writeInteger(UInt32(payload.count)) + buffer.writeBytes(payload)
    }

    static func read(from buffer: inout ByteBuffer) throws -> Self { throw AgentWireError() }
}

final class AgentPrivateKey<Kind: AgentKeyKind>: NIOSSHPrivateKeyProtocol {
    static var keyPrefix: String { Kind.name }

    let publicKey: NIOSSHPublicKeyProtocol
    private let blob: Data
    private let socketPath: String

    init(identityBlob: Data, socketPath: String) throws {
        var reader = SSHWireReader(identityBlob)
        guard let type = reader.readString(), String(decoding: type, as: UTF8.self) == Kind.name else {
            throw SSHError.agentKeyUnsupported(Kind.name)
        }
        self.publicKey = AgentPublicKey<Kind>(body: Data(identityBlob.dropFirst(4 + type.count)))
        self.blob = identityBlob
        self.socketPath = socketPath
    }

    func signature<D: DataProtocol>(for data: D) throws -> NIOSSHSignatureProtocol {
        let result = try SSHAgentClient.sign(blob: blob, data: Data(data), socketPath: socketPath)
        guard result.algorithm == Kind.name else { throw SSHError.agentKeyUnsupported(result.algorithm) }
        return AgentSignature<Kind>(payload: result.signature)
    }
}

enum AgentAuthentication {
    static func isSupported(keyType: String) -> Bool {
        [AgentEd25519.name, AgentECDSAP256.name, AgentECDSAP384.name, AgentECDSAP521.name].contains(keyType)
    }

    static func privateKey(for identity: OpenSSHPublicInfo, socketPath: String) throws -> NIOSSHPrivateKey {
        switch identity.type {
        case AgentEd25519.name:
            return NIOSSHPrivateKey(custom: try AgentPrivateKey<AgentEd25519>(identityBlob: identity.blob, socketPath: socketPath))
        case AgentECDSAP256.name:
            return NIOSSHPrivateKey(custom: try AgentPrivateKey<AgentECDSAP256>(identityBlob: identity.blob, socketPath: socketPath))
        case AgentECDSAP384.name:
            return NIOSSHPrivateKey(custom: try AgentPrivateKey<AgentECDSAP384>(identityBlob: identity.blob, socketPath: socketPath))
        case AgentECDSAP521.name:
            return NIOSSHPrivateKey(custom: try AgentPrivateKey<AgentECDSAP521>(identityBlob: identity.blob, socketPath: socketPath))
        default:
            throw SSHError.agentKeyUnsupported(identity.type)
        }
    }

    /// Offers the agent's key once; a second request means the server refused it.
    final class Delegate: NIOSSHClientUserAuthenticationDelegate {
        private let username: String
        private let key: NIOSSHPrivateKey
        private var offered = false

        init(username: String, key: NIOSSHPrivateKey) {
            self.username = username
            self.key = key
        }

        func nextAuthenticationType(
            availableMethods: NIOSSHAvailableUserAuthenticationMethods,
            nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
        ) {
            guard availableMethods.contains(.publicKey) else {
                nextChallengePromise.fail(SSHClientError.unsupportedPrivateKeyAuthentication)
                return
            }
            guard !offered else {
                nextChallengePromise.fail(SSHClientError.allAuthenticationOptionsFailed)
                return
            }
            offered = true
            nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(
                username: username,
                serviceName: "",
                offer: .privateKey(.init(privateKey: key))
            ))
        }
    }

    /// Builds the key once, so an unsupported identity fails here with a clear error. Each attempt gets a fresh
    /// `Delegate` (Citadel methods are single-use and the delegate remembers that it already offered the key);
    /// there is deliberately no fallback to any other method, in particular never to a password.
    static func method(username: String, identity: OpenSSHPublicInfo, socketPath: String) throws -> @Sendable () -> SSHAuthenticationMethod {
        let key = try privateKey(for: identity, socketPath: socketPath)
        return { SSHAuthenticationMethod.custom(Delegate(username: username, key: key)) }
    }
}
