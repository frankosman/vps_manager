import SwiftData

/// The one list of persisted models, shared by the app and tests.
///
/// Changes must stay additive (new models, new properties with defaults): SwiftData then migrates existing stores
/// automatically. `ChainMigrationTests` opens a v0.2.0-shaped store with this schema to prove it.
enum AppSchema {
    static let models: [any PersistentModel.Type] = [
        Server.self, SSHKeyRecord.self, CommandSnippet.self, AlertRule.self,
        Chain.self, ChainNode.self,
    ]

    static var current: Schema { Schema(models) }
}
