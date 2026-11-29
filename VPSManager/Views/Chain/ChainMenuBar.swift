import AppKit
import SwiftData
import SwiftUI

/// Menu bar icon of the chain: what a VPN client would show. Separate from the servers icon.
struct ChainMenuLabel: View {
    @Environment(AppServices.self) private var services

    var body: some View {
        Image(systemName: symbol)
    }

    private var symbol: String {
        switch services.tunnel.state {
        case .stopped: return "point.3.connected.trianglepath.dotted"
        case .failed: return "exclamationmark.triangle"
        case .connecting, .reconnecting: return "arrow.triangle.2.circlepath"
        case .up:
            switch services.chainStatus.health {
            case .down: return "exclamationmark.triangle.fill"
            case .degraded: return "point.3.filled.connected.trianglepath.dotted"
            default: return "point.3.filled.connected.trianglepath.dotted"
            }
        }
    }
}

/// The panel that opens from the chain icon: on/off, the chain at a glance, quick checks.
struct ChainMenuPanel: View {
    @Environment(AppServices.self) private var services
    @Environment(\.openWindow) private var openWindow
    @Query(sort: \Chain.createdAt) private var chains: [Chain]
    @Query private var nodes: [ChainNode]
    @Query private var servers: [Server]

    @State private var routeQuery = ""
    @State private var routeAnswer: String?

    private var config: ChainConfig? { chains.first?.config(nodes: nodes, servers: servers) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let config {
                header(config)
                Divider()
                ChainMiniDiagram(config: config)
                if services.chainStatus.pendingChanges > 0 {
                    Label("Не применено изменений: \(services.chainStatus.pendingChanges)", systemImage: "exclamationmark.circle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Divider()
                routeCheck(config)
            } else {
                Text("Цепочка не настроена").font(.headline)
                Text("Создайте её в разделе «Цепочка» главного окна.").font(.caption).foregroundStyle(.secondary)
            }
            Divider()
            HStack {
                Button("Открыть VPS Manager") { showMainWindow() }
                Spacer()
                Button("Выйти") { NSApplication.shared.terminate(nil) }
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 320)
    }

    private func header(_ config: ChainConfig) -> some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text(config.name).font(.headline)
                Text(services.tunnel.state.title).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("", isOn: Binding(
                get: { services.tunnel.state.isRunning },
                set: { on in on ? services.startTunnel(config) : services.tunnel.stop() }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            .controlSize(.large)
        }
    }

    private func routeCheck(_ config: ChainConfig) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            TextField("Куда пойдёт сайт…", text: $routeQuery)
                .textFieldStyle(.roundedBorder)
                .onSubmit { Task { await check(config) } }
            if let routeAnswer {
                Text(routeAnswer).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// Follows the whole chain: the ingress decides first; if it sends to the egress group, the active egress decides.
    private func check(_ config: ChainConfig) async {
        let query = routeQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty, let ingress = config.ingress else { return }
        let client = RulesdClient(pool: services.pool)
        do {
            let first = try await client.route(query, on: ingress.server)
            let exitName = first.resolved ?? first.outbound
            guard exitName != "direct",
                  let egress = config.egress.first(where: { $0.linkName == exitName }) ?? config.egress.first
            else {
                routeAnswer = "\(ingress.server.name): напрямую"
                return
            }
            let second = try await client.route(query, on: egress.server)
            let final = second.resolved ?? second.outbound
            routeAnswer = "\(ingress.server.name) → \(egress.server.name) → " + (final == "direct" ? "напрямую" : final)
        } catch {
            routeAnswer = describe(error)
        }
    }

    private func showMainWindow() {
        if let window = NSApp.windows.first(where: { $0.canBecomeMain }) {
            window.makeKeyAndOrderFront(nil)
            if window.isMiniaturized { window.deminiaturize(nil) }
        } else {
            openWindow(id: "main")
        }
        NSApp.activate(ignoringOtherApps: true)
    }
}

private struct ChainMiniDiagram: View {
    @Environment(AppServices.self) private var services
    let config: ChainConfig

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let ingress = config.ingress {
                row(name: ingress.server.name, role: "ingress", health: nodeHealth(ingress), note: nil)
            }
            ForEach(config.egress) { node in
                row(
                    name: node.server.name,
                    role: node.linkName ?? "egress",
                    health: linkHealth(node),
                    note: services.chainStatus.activeEgress?.member == node.linkName ? "активен" : nil
                )
            }
        }
    }

    private func row(name: String, role: String, health: Health, note: String?) -> some View {
        HStack(spacing: 8) {
            Circle().fill(health.color).frame(width: 8, height: 8)
            Text(name).font(.callout)
            Text(role).font(.caption).foregroundStyle(.secondary)
            Spacer()
            if let note { Text(note).font(.caption).foregroundStyle(.green) }
        }
    }

    private func nodeHealth(_ node: ChainConfig.Node) -> Health {
        guard let state = services.chainStatus.nodes[node.id] else { return .neutral }
        if state.error != nil { return .critical }
        return state.status?.mihomo.active == true ? .normal : .critical
    }

    private func linkHealth(_ node: ChainConfig.Node) -> Health {
        guard let ingress = config.ingress, let name = node.linkName,
              let link = services.chainStatus.nodes[ingress.id]?.status?.links.first(where: { $0.name == name })
        else { return services.chainStatus.nodes[node.id]?.error == nil ? .neutral : .critical }
        if link.unit != "active" || link.alive == false { return .critical }
        return link.alive == true ? .normal : .warning
    }
}
