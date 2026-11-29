import Foundation

// Responses of `rulesd … --json` (contract api: 1). The Go side keeps golden files for every response in
// server/internal/cli/testdata; RulesdContractTests decodes each of them with these types.
// Keys are snake_case on the wire and decoded with `.convertFromSnakeCase`.

struct RulesdVersion: Decodable, Sendable, Equatable {
    let api: Int
    let rulesd: String
    let mihomo: String
    let installed: Bool
    let role: String
}

enum RuleMatch: String, Codable, CaseIterable, Sendable {
    case domainSuffix = "domain_suffix"
    case domain
    case ipCIDR = "ip_cidr"

    var title: String {
        switch self {
        case .domainSuffix: "Домен и поддомены"
        case .domain: "Точный домен"
        case .ipCIDR: "Сеть (CIDR)"
        }
    }
}

struct RoutingRule: Codable, Sendable, Hashable, Identifiable {
    var match: RuleMatch
    var value: String
    var outbound: String

    /// Identity for SwiftUI lists; the server identifies rules by match + value (duplicates are rejected there).
    var id: String { "\(match.rawValue)|\(value)" }
}

struct RulesSet: Decodable, Sendable, Equatable {
    let revision: String
    let role: String
    let `default`: String
    let rules: [RoutingRule]
}

/// What `rules replace --file` reads: the whole set, in order.
struct RulesReplacement: Encodable, Sendable {
    let `default`: String
    let rules: [RoutingRule]
}

struct RevisionChange: Decodable, Sendable, Equatable {
    let revision: String
    let changed: Bool
}

struct NodeOutbound: Codable, Sendable, Hashable {
    var name: String
    var type: String
    var address: String?
    var fromEnv: String?
    var members: [String]?
    var checkURL: String?
    var interval: Int?

    var isGroup: Bool { ["fallback", "url-test", "load-balance"].contains(type) }

    enum CodingKeys: String, CodingKey {
        case name, type, address, members, interval
        case fromEnv = "from_env"
        case checkURL = "check_url"
    }
}

struct NodeDescription: Decodable, Sendable, Equatable {
    let revision: String
    let role: String
    let socksPort: Int
    let controllerPort: Int
    let outbounds: [NodeOutbound]

    enum CodingKeys: String, CodingKey {
        case revision, role, outbounds
        case socksPort = "socks_port"
        case controllerPort = "controller_port"
    }

    /// Names a rule may point to: `direct` always exists, plus every outbound and group declared on the node.
    var targets: [String] { ["direct"] + outbounds.map(\.name) }
}

struct RouteResult: Decodable, Sendable, Equatable {
    struct Match: Decodable, Sendable, Equatable {
        let index: Int
        let rule: RoutingRule
    }

    let target: String
    let kind: String
    let match: Match?
    let outbound: String
    let resolved: String?
    let resolvedError: String?

    enum CodingKeys: String, CodingKey {
        case target, kind, match, outbound, resolved
        case resolvedError = "resolved_error"
    }
}

struct RulesDiff: Decodable, Sendable, Equatable {
    struct DefaultChange: Decodable, Sendable, Equatable {
        let from: String
        let to: String
    }

    let pending: Bool
    let rulesRevision: String
    let appliedRulesRevision: String
    let nodeChanged: Bool
    let changesKnown: Bool
    let `default`: DefaultChange?
    let added: [RoutingRule]
    let removed: [RoutingRule]
    let reordered: Bool

    enum CodingKeys: String, CodingKey {
        case pending, added, removed, reordered
        case rulesRevision = "rules_revision"
        case appliedRulesRevision = "applied_rules_revision"
        case nodeChanged = "node_changed"
        case changesKnown = "changes_known"
        case `default`
    }
}

struct ApplyResult: Decodable, Sendable, Equatable {
    let revision: String
    let nodeRevision: String
    let changed: Bool
    let historyID: String?
    let warnings: [String]
    /// Only in `rollback` responses.
    let restoredID: String?

    enum CodingKeys: String, CodingKey {
        case revision, changed, warnings
        case nodeRevision = "node_revision"
        case historyID = "history_id"
        case restoredID = "restored_id"
    }
}

struct HistoryEntry: Decodable, Sendable, Equatable, Identifiable {
    let id: String
    let revision: String
    /// RFC 3339 timestamp as sent by the server; parsed for display only.
    let at: String
    let `default`: String
    let rules: Int
    let applied: Bool

    var date: Date? { ISO8601DateFormatter().date(from: at) }
}

struct HistoryList: Decodable, Sendable, Equatable {
    let entries: [HistoryEntry]
}

struct InstallStep: Decodable, Sendable, Equatable {
    let name: String
    let changed: Bool
    let detail: String?
}

struct InstallResult: Decodable, Sendable, Equatable {
    let role: String
    let release: String
    let changed: Bool
    let steps: [InstallStep]
}

struct UninstallResult: Decodable, Sendable, Equatable {
    let purged: Bool
    let changed: Bool
    let steps: [InstallStep]
}

struct LinkKey: Decodable, Sendable, Equatable {
    let publicKey: String
    let fingerprint: String
    let created: Bool

    enum CodingKeys: String, CodingKey {
        case fingerprint, created
        case publicKey = "public_key"
    }
}

struct LinkAuthorization: Decodable, Sendable, Equatable {
    let name: String
    let user: String
    let socksPort: Int
    let fingerprint: String
    /// The egress host key as the egress itself reports it; the ingress pins it in its known_hosts.
    let hostKey: String?
    let hostKeyFingerprint: String?
    let changed: Bool
    let authorizedLine: String

    enum CodingKeys: String, CodingKey {
        case name, user, fingerprint, changed
        case socksPort = "socks_port"
        case hostKey = "host_key"
        case hostKeyFingerprint = "host_key_fingerprint"
        case authorizedLine = "authorized_line"
    }
}

struct LinkAdded: Decodable, Sendable, Equatable {
    let name: String
    let unit: String
    let address: String
    let localPort: Int
    let group: String?
    let members: [String]?
    let changed: Bool
    let listening: Bool
    let hostKeyFingerprint: String
    let nodeRevision: String

    enum CodingKeys: String, CodingKey {
        case name, unit, address, group, members, changed, listening
        case localPort = "local_port"
        case hostKeyFingerprint = "host_key_fingerprint"
        case nodeRevision = "node_revision"
    }
}

struct LinkRemoved: Decodable, Sendable, Equatable {
    let name: String
    let changed: Bool
    let removedGroups: [String]?

    enum CodingKeys: String, CodingKey {
        case name, changed
        case removedGroups = "removed_groups"
    }
}

struct SecretSetResult: Decodable, Sendable, Equatable {
    let name: String
    let changed: Bool
    let pending: Bool
}

struct SecretStatus: Decodable, Sendable, Equatable {
    let set: [String: Bool]
}

struct NodeStatus: Decodable, Sendable, Equatable {
    struct Mihomo: Decodable, Sendable, Equatable {
        let active: Bool
        let controller: Bool
        let controllerError: String?

        enum CodingKeys: String, CodingKey {
            case active, controller
            case controllerError = "controller_error"
        }
    }

    struct Link: Decodable, Sendable, Equatable, Identifiable {
        let name: String
        let host: String
        let port: Int
        let user: String
        let localPort: Int
        let remotePort: Int
        let unit: String
        let listening: Bool
        let inNode: Bool
        let alive: Bool?
        let delayMS: Int

        var id: String { name }

        enum CodingKeys: String, CodingKey {
            case name, host, port, user, unit, listening, alive
            case localPort = "local_port"
            case remotePort = "remote_port"
            case inNode = "in_node"
            case delayMS = "delay_ms"
        }
    }

    struct Member: Decodable, Sendable, Equatable {
        let name: String
        let alive: Bool?
        let delayMS: Int

        enum CodingKeys: String, CodingKey {
            case name, alive
            case delayMS = "delay_ms"
        }
    }

    struct Group: Decodable, Sendable, Equatable, Identifiable {
        let name: String
        let type: String
        let now: String?
        let members: [Member]

        var id: String { name }
    }

    let role: String
    let mihomo: Mihomo
    let links: [Link]
    let groups: [Group]
    let authorized: [String]
}

struct DoctorReport: Decodable, Sendable, Equatable {
    struct Check: Decodable, Sendable, Equatable {
        let name: String
        let status: String
        let detail: String?
    }

    let ok: Bool
    let checks: [Check]
}

/// `{"error": {...}}` from rulesd.
struct RulesdErrorBody: Decodable, Sendable {
    struct Body: Decodable, Sendable {
        let code: String
        let message: String
        let detail: String?
    }

    let error: Body
}
