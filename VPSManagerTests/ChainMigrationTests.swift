import SwiftData
import XCTest
@testable import VPSManager

/// v0.2.0 stores knew only four models. Opening such a store with the current schema must keep the data.
@MainActor
final class ChainMigrationTests: XCTestCase {
    func testV020StoreOpensWithChainModels() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vpsm-migration-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("store.sqlite")

        let serverID = UUID()
        do {
            let old = Schema([Server.self, SSHKeyRecord.self, CommandSnippet.self, AlertRule.self])
            let container = try ModelContainer(for: old, configurations: ModelConfiguration(schema: old, url: url))
            container.mainContext.insert(Server(id: serverID, name: "old", host: "192.0.2.1", username: "root"))
            try container.mainContext.save()
        }

        let schema = AppSchema.current
        let container = try ModelContainer(for: schema, configurations: ModelConfiguration(schema: schema, url: url))
        let servers = try container.mainContext.fetch(FetchDescriptor<Server>())
        XCTAssertEqual(servers.map(\.id), [serverID], "серверы должны пережить добавление моделей цепочки")

        let chain = Chain(name: "main")
        container.mainContext.insert(chain)
        container.mainContext.insert(ChainNode(chainID: chain.id, serverID: serverID, role: .ingress))
        try container.mainContext.save()
        XCTAssertEqual(try container.mainContext.fetch(FetchDescriptor<ChainNode>()).count, 1)
    }

    func testConfigSkipsMissingServersAndOrdersEgress() {
        let ingress = Server(name: "in", host: "192.0.2.1", username: "root")
        let e1 = Server(name: "e1", host: "192.0.2.2", username: "root")
        let e2 = Server(name: "e2", host: "192.0.2.3", username: "root")
        let chain = Chain(name: "c")
        let nodes = [
            ChainNode(chainID: chain.id, serverID: ingress.id, role: .ingress),
            ChainNode(chainID: chain.id, serverID: e2.id, role: .egress, order: 1, linkName: "egress-2"),
            ChainNode(chainID: chain.id, serverID: e1.id, role: .egress, order: 0, linkName: "egress-1"),
            ChainNode(chainID: chain.id, serverID: UUID(), role: .egress, order: 2, linkName: "egress-3"),
            ChainNode(chainID: UUID(), serverID: e1.id, role: .egress),
        ]
        let config = chain.config(nodes: nodes, servers: [ingress, e1, e2])
        XCTAssertEqual(config.ingress?.server.id, ingress.id)
        XCTAssertEqual(config.egress.map(\.linkName), ["egress-1", "egress-2"])
    }
}
