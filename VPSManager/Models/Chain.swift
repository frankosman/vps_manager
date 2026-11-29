import Foundation
import SwiftData

/// A routing chain: Mac (Surge) → ingress → one or more egress nodes. The servers themselves are regular `Server`
/// records; the chain only says which of them play which role. Rules live on the servers (`rulesd`), not here.
///
/// Every property has a default so the store migrates automatically (additive change) from v0.2.0.
@Model
final class Chain {
    @Attribute(.unique) var id: UUID = UUID()
    var name: String = ""
    /// Port on the Mac that Surge points to (SOCKS5 127.0.0.1:<port>).
    var localSocksPort: Int = 1080
    /// Start the tunnel when the app launches.
    var tunnelAutoStart: Bool = false
    var createdAt: Date = Date.now

    init(id: UUID = UUID(), name: String, localSocksPort: Int = 1080, tunnelAutoStart: Bool = false) {
        self.id = id
        self.name = name
        self.localSocksPort = localSocksPort
        self.tunnelAutoStart = tunnelAutoStart
        self.createdAt = .now
    }
}

enum ChainRole: String, Codable, CaseIterable, Sendable {
    case ingress
    case egress

    var title: String {
        switch self {
        case .ingress: "Ingress"
        case .egress: "Egress"
        }
    }
}

/// A server's place in a chain. Plain UUID references (no SwiftData relationships) keep deletes predictable:
/// removing a `Server` never cascades into a chain, the chain shows the node as missing instead.
@Model
final class ChainNode {
    @Attribute(.unique) var id: UUID = UUID()
    var chainID: UUID = UUID()
    var serverID: UUID = UUID()
    var roleRaw: String = ChainRole.egress.rawValue
    /// Order of egress nodes in the fallback group: the first live one carries the traffic.
    var order: Int = 0
    /// Link and outbound name on the ingress (`egress-1`, …); nil for the ingress itself.
    var linkName: String?
    /// Release reported by `rulesd install` the last time the app deployed this node.
    var installedRelease: String?
    var lastDeployAt: Date?

    init(chainID: UUID, serverID: UUID, role: ChainRole, order: Int = 0, linkName: String? = nil) {
        self.id = UUID()
        self.chainID = chainID
        self.serverID = serverID
        self.roleRaw = role.rawValue
        self.order = order
        self.linkName = linkName
    }

    var role: ChainRole { ChainRole(rawValue: roleRaw) ?? .egress }
}

/// Immutable, `Sendable` snapshot of a chain with its nodes, safe to hand to background work.
struct ChainConfig: Identifiable, Hashable, Sendable {
    struct Node: Identifiable, Hashable, Sendable {
        let id: UUID
        let server: ServerConfig
        let role: ChainRole
        let order: Int
        let linkName: String?
    }

    let id: UUID
    let name: String
    let localSocksPort: Int
    let nodes: [Node]

    var ingress: Node? { nodes.first { $0.role == .ingress } }
    var egress: [Node] { nodes.filter { $0.role == .egress }.sorted { $0.order < $1.order } }

    /// Keychain account for the egress proxy URL of this chain (never stored in SwiftData).
    static func proxyAccount(_ chainID: UUID) -> String { "chain-proxy.\(chainID.uuidString)" }
}

extension Chain {
    /// Builds a snapshot; nodes whose server no longer exists are skipped (the UI reports them separately).
    func config(nodes: [ChainNode], servers: [Server]) -> ChainConfig {
        let byID = Dictionary(servers.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let mine = nodes.filter { $0.chainID == id }
        return ChainConfig(
            id: id,
            name: name,
            localSocksPort: localSocksPort,
            nodes: mine.compactMap { node in
                guard let server = byID[node.serverID] else { return nil }
                return ChainConfig.Node(id: node.id, server: server.config, role: node.role, order: node.order, linkName: node.linkName)
            }
        )
    }
}
