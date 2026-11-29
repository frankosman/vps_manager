import SwiftData
import SwiftUI

enum SidebarItem: Hashable {
    case chain
    case server(UUID)
    case keys
    case commands
    case alerts
}

struct ContentView: View {
    @Environment(AppServices.self) private var services
    @Query(sort: \Server.name) private var servers: [Server]
    @State private var selection: SidebarItem?
    @State private var showAddServer = false

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section("Цепочка") {
                    ChainSidebarRow()
                        .tag(SidebarItem.chain)
                }
                Section("Серверы") {
                    ForEach(servers) { server in
                        ServerRow(server: server)
                            .tag(SidebarItem.server(server.id))
                    }
                }
                Section("Инструменты") {
                    Label("SSH-ключи", systemImage: "key.horizontal")
                        .tag(SidebarItem.keys)
                    Label("Команды", systemImage: "terminal")
                        .tag(SidebarItem.commands)
                    Label("Оповещения", systemImage: "bell.badge")
                        .tag(SidebarItem.alerts)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 220, ideal: 250, max: 300)
            .toolbar {
                ToolbarItem {
                    Button {
                        showAddServer = true
                    } label: {
                        Label("Добавить сервер", systemImage: "plus")
                    }
                    .help("Добавить сервер")
                }
            }
        } detail: {
            detail
        }
        .onChange(of: servers.map(\.config), initial: true) { _, configs in
            services.monitoring.sync(with: configs)
            services.alerts.sync(with: configs)
        }
        .sheet(isPresented: $showAddServer) {
            AddServerWizard { selection = .server($0.id) }
        }
        .sheet(
            item: Binding(
                get: { services.hostKeyPrompts.current },
                set: { _ in } // resolved only through the buttons
            )
        ) { pending in
            HostKeyPromptSheet(challenge: pending.challenge) { services.hostKeyPrompts.resolve($0) }
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .chain:
            ChainView()
        case .server(let id):
            if let server = servers.first(where: { $0.id == id }) {
                ServerDetailView(server: server)
            } else {
                ContentUnavailableView("Сервер не найден", systemImage: "questionmark.folder")
            }
        case .keys:
            KeysView()
        case .commands:
            CommandsView()
        case .alerts:
            AlertsView()
        case nil:
            ContentUnavailableView(
                "Выберите сервер",
                systemImage: "server.rack",
                description: Text("Добавьте VPS кнопкой «+» в сайдбаре.")
            )
        }
    }
}

struct ServerRow: View {
    @Environment(AppServices.self) private var services
    let server: Server

    var body: some View {
        let state = services.monitoring.state(for: server.id)
        HStack(spacing: 10) {
            StatusDot(status: state.status, monitored: server.monitoringEnabled)
            VStack(alignment: .leading, spacing: 3) {
                Text(server.name)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                Text(server.config.address)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
    }
}

struct ChainSidebarRow: View {
    @Environment(AppServices.self) private var services

    var body: some View {
        HStack(spacing: 10) {
            Circle().fill(color).frame(width: 9, height: 9)
            VStack(alignment: .leading, spacing: 3) {
                Text("Mac → ingress → egress").font(.body.weight(.medium)).lineLimit(1)
                Text(services.tunnel.state.title).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.vertical, 3)
    }

    private var color: Color {
        guard services.tunnel.state.isRunning else { return Color.secondary.opacity(0.5) }
        switch services.chainStatus.health {
        case .ok: return Health.normal.color
        case .degraded: return Health.warning.color
        case .down: return Health.critical.color
        case .unknown: return Health.neutral.color
        }
    }
}
