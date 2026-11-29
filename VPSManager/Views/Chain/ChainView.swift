import SwiftData
import SwiftUI

/// The «Цепочка» screen: status of every link, the tunnel switch for Surge, deploy journal and rule editors.
struct ChainView: View {
    @Environment(AppServices.self) private var services
    @Environment(\.modelContext) private var context
    @Query(sort: \Chain.createdAt) private var chains: [Chain]
    @Query private var nodes: [ChainNode]
    @Query private var servers: [Server]

    @State private var showWizard = false
    @State private var editRole: ChainRole = .ingress
    @State private var editEgressIndex = 0
    @State private var confirmUninstall = false
    @State private var error: String?

    private var chain: Chain? { chains.first }
    private var config: ChainConfig? { chain?.config(nodes: nodes, servers: servers) }

    var body: some View {
        Group {
            if let chain, let config {
                ScrollView {
                    VStack(alignment: .leading, spacing: Theme.spacing) {
                        statusBanner(config)
                        ChainDiagram(config: config)
                        tunnelPanel(chain, config)
                        deployPanel(config)
                        rulesPanel(config)
                    }
                    .padding(20)
                    .frame(maxWidth: 1100, alignment: .leading)
                }
                .navigationTitle(chain.name)
                .toolbar {
                    ToolbarItemGroup {
                        Button {
                            services.chainStatus.refreshNow()
                        } label: {
                            Label("Обновить", systemImage: "arrow.clockwise")
                        }
                        Button {
                            showWizard = true
                        } label: {
                            Label("Изменить цепочку", systemImage: "slider.horizontal.3")
                        }
                        Menu {
                            Button("Удалить серверную часть с узлов…", role: .destructive) { confirmUninstall = true }
                            Button("Забыть цепочку в приложении", role: .destructive) { forget(chain) }
                        } label: {
                            Label("Ещё", systemImage: "ellipsis.circle")
                        }
                    }
                }
                .sheet(isPresented: $showWizard) {
                    ChainWizard(chain: chain) { _ in deploy() }
                }
                .confirmationDialog(
                    "Удалить серверную часть со всех узлов?",
                    isPresented: $confirmUninstall
                ) {
                    Button("Удалить (rulesd uninstall --purge)", role: .destructive) { uninstall(config) }
                } message: {
                    Text("Остановит mihomo и связи, удалит /etc/selfvpn, /var/lib/selfvpn и пользователей selfvpn. Правила будут потеряны.")
                }
            } else {
                PanelEmptyState(
                    title: "Цепочка не настроена",
                    message: "Mac → ingress → egress: Surge отправляет трафик в локальный порт, приложение держит SSH-туннель до ingress, а правила на узлах решают, куда идёт каждый сайт.",
                    systemImage: "point.3.connected.trianglepath.dotted"
                ) {
                    Button("Создать цепочку…") { showWizard = true }
                        .buttonStyle(.borderedProminent)
                        .padding(.top, 6)
                }
                .padding(40)
                .sheet(isPresented: $showWizard) {
                    ChainWizard(chain: nil) { _ in deploy() }
                }
            }
        }
        .errorAlert(message: $error)
    }

    // MARK: Panels

    @ViewBuilder
    private func statusBanner(_ config: ChainConfig) -> some View {
        let health = services.chainStatus.health
        let tunnel = services.tunnel.state
        switch health {
        case .ok:
            NoticeBanner(health: .normal, title: "Цепочка работает", message: activeLine) { tunnelToggle(config) }
        case .degraded(let why):
            NoticeBanner(health: .warning, title: "Цепочка работает с оговорками", message: why) { tunnelToggle(config) }
        case .down(let why):
            NoticeBanner(health: .critical, title: "Цепочка не работает", message: why) { tunnelToggle(config) }
        case .unknown:
            NoticeBanner(health: .neutral, title: "Проверяю узлы…", message: tunnel.title) { tunnelToggle(config) }
        }
    }

    private var activeLine: String? {
        var parts: [String] = []
        if let active = services.chainStatus.activeEgress { parts.append("трафик идёт через \(active.member)") }
        let pending = services.chainStatus.pendingChanges
        if pending > 0 { parts.append("не применено: \(pending)") }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func tunnelToggle(_ config: ChainConfig) -> some View {
        Toggle(isOn: Binding(
            get: { services.tunnel.state.isRunning },
            set: { on in on ? services.startTunnel(config) : services.tunnel.stop() }
        )) {
            Text("Туннель")
        }
        .toggleStyle(.switch)
    }

    private func tunnelPanel(_ chain: Chain, _ config: ChainConfig) -> some View {
        SectionCard(title: "Туннель для Surge", systemImage: "network") {
            HStack(spacing: 24) {
                LabeledContent("Состояние", value: services.tunnel.state.title)
                LabeledContent("Порт", value: "127.0.0.1:\(chain.localSocksPort)")
                LabeledContent("Соединений", value: "\(services.tunnel.activeConnections)")
            }
            if case .reconnecting(let why) = services.tunnel.state {
                StateRow(health: .warning, text: why)
            }
            if case .failed(let why) = services.tunnel.state {
                StateRow(health: .critical, text: why)
            }
            DisclosureGroup("Настройка Surge") {
                let snippet = SurgeSnippet.text(port: chain.localSocksPort, ingressHost: config.ingress?.server.host ?? "<IP ingress>")
                Text(snippet)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                HStack {
                    Button("Скопировать") { copyToClipboard(snippet) }
                    Text("Правила DIRECT для VPS Manager и ingress обязательны: иначе SSH туннеля уйдёт в сам туннель. UDP через SSH не проходит — выберите в Surge REJECT или DIRECT.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func deployPanel(_ config: ChainConfig) -> some View {
        SectionCard(title: "Серверная часть", systemImage: "shippingbox") {
            HStack {
                if let manifest = try? services.components.bundledManifest() {
                    Text("В приложении: rulesd \(manifest.rulesd) · mihomo скачивается при установке")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    StateRow(health: .critical, text: ComponentError.rulesdNotBundled.localizedDescription)
                }
                Spacer()
                Button(services.deployer.isRunning ? "Идёт установка…" : "Установить / обновить") { deploy() }
                    .disabled(services.deployer.isRunning)
            }
            if let failure = services.deployer.lastError {
                StateRow(health: .critical, text: failure)
            }
            if !services.deployer.log.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(services.deployer.log) { line in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            journalIcon(line.status)
                            Text(line.serverName).font(.caption.weight(.semibold)).frame(width: 120, alignment: .leading)
                            Text(line.step).font(.caption)
                            if let detail = line.detail {
                                Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                            }
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func journalIcon(_ status: DeployLogLine.Status) -> some View {
        switch status {
        case .running: ProgressView().controlSize(.mini).frame(width: 14)
        case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).frame(width: 14)
        case .skipped: Image(systemName: "arrow.uturn.right.circle").foregroundStyle(.secondary).frame(width: 14)
        case .failed: Image(systemName: "xmark.octagon.fill").foregroundStyle(.red).frame(width: 14)
        }
    }

    private func rulesPanel(_ config: ChainConfig) -> some View {
        SectionCard(title: "Правила", systemImage: "arrow.triangle.branch") {
            Picker("Узел", selection: $editRole) {
                Text("Ingress").tag(ChainRole.ingress)
                Text("Egress").tag(ChainRole.egress)
            }
            .pickerStyle(.segmented)
            .frame(width: 260)
            if editRole == .egress, config.egress.count > 1 {
                Picker("Egress", selection: $editEgressIndex) {
                    ForEach(Array(config.egress.enumerated()), id: \.offset) { index, node in
                        Text(node.server.name).tag(index)
                    }
                }
                .frame(width: 260)
            }
            if let node = editRole == .ingress ? config.ingress : config.egress[safe: editEgressIndex] ?? config.egress.first {
                RulesEditorView(server: node.server, role: node.role)
                    .id(node.id)
            }
        }
    }

    // MARK: Actions

    private func deploy() {
        guard let config = services.currentChain() else { return }
        let proxy = services.proxyURL(for: config.id)
        Task {
            guard let outcome = await services.deployer.deploy(config, proxyURL: proxy) else { return }
            for node in nodes where node.chainID == config.id {
                if let release = outcome.releases[node.id] {
                    node.installedRelease = release
                    node.lastDeployAt = .now
                }
                if let link = outcome.linkNames[node.id] { node.linkName = link }
            }
            try? context.save()
            services.chainDidChange()
            services.chainStatus.refreshNow()
            if !services.tunnel.state.isRunning, chain?.tunnelAutoStart == true {
                services.startTunnel(config)
            }
        }
    }

    private func uninstall(_ config: ChainConfig) {
        services.tunnel.stop()
        let client = RulesdClient(pool: services.pool)
        Task {
            var failures: [String] = []
            for node in config.nodes {
                do {
                    _ = try await client.uninstall(purge: true, on: node.server)
                } catch {
                    failures.append("\(node.server.name): \(describe(error))")
                }
            }
            if !failures.isEmpty { self.error = failures.joined(separator: "\n") }
            services.chainStatus.refreshNow()
        }
    }

    private func forget(_ chain: Chain) {
        services.tunnel.stop()
        for node in nodes where node.chainID == chain.id { context.delete(node) }
        services.setProxyURL(nil, for: chain.id)
        context.delete(chain)
        try? context.save()
        services.chainDidChange()
    }
}

/// Mac → ingress → egress cards with live state from `rulesd status`.
struct ChainDiagram: View {
    @Environment(AppServices.self) private var services
    let config: ChainConfig

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            card(title: "Mac", subtitle: "Surge → 127.0.0.1:\(config.localSocksPort)", health: tunnelHealth, detail: services.tunnel.state.title)
            arrow
            if let ingress = config.ingress {
                card(title: ingress.server.name, subtitle: "ingress · \(ingress.server.host)", health: nodeHealth(ingress), detail: nodeDetail(ingress))
            }
            arrow
            VStack(spacing: 8) {
                ForEach(config.egress) { node in
                    card(
                        title: node.server.name,
                        subtitle: "egress · \(node.linkName ?? "—")" + (isActive(node) ? " · активен" : ""),
                        health: linkHealth(node),
                        detail: linkDetail(node)
                    )
                }
            }
        }
    }

    private var arrow: some View {
        Image(systemName: "arrow.right").foregroundStyle(.secondary)
    }

    private func card(title: String, subtitle: String, health: Health, detail: String?) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Circle().fill(health.color).frame(width: 8, height: 8)
                Text(title).font(.headline).lineLimit(1)
            }
            Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            Text(detail ?? " ").font(.caption2).foregroundStyle(.secondary).lineLimit(2)
        }
        .frame(minWidth: 180, maxWidth: .infinity, alignment: .leading)
        .panel(tint: health == .critical ? health.color : nil, padding: 12)
    }

    private var tunnelHealth: Health {
        switch services.tunnel.state {
        case .up: .normal
        case .connecting, .reconnecting: .warning
        case .failed: .critical
        case .stopped: .neutral
        }
    }

    private func state(_ node: ChainConfig.Node) -> ChainStatusService.NodeState? { services.chainStatus.nodes[node.id] }

    private func nodeHealth(_ node: ChainConfig.Node) -> Health {
        guard let state = state(node) else { return .neutral }
        if state.error != nil { return .critical }
        return state.status?.mihomo.active == true ? .normal : .critical
    }

    private func nodeDetail(_ node: ChainConfig.Node) -> String? {
        guard let state = state(node) else { return "нет данных" }
        if let error = state.error { return error }
        guard let status = state.status else { return nil }
        var parts = [status.mihomo.active ? "mihomo работает" : "mihomo остановлен"]
        if state.diff?.pending == true { parts.append("есть неприменённые правки") }
        return parts.joined(separator: " · ")
    }

    private func link(_ node: ChainConfig.Node) -> NodeStatus.Link? {
        guard let ingress = config.ingress, let name = node.linkName else { return nil }
        return services.chainStatus.nodes[ingress.id]?.status?.links.first { $0.name == name }
    }

    private func isActive(_ node: ChainConfig.Node) -> Bool {
        services.chainStatus.activeEgress?.member == node.linkName
    }

    private func linkHealth(_ node: ChainConfig.Node) -> Health {
        if state(node)?.error != nil { return .critical }
        guard let link = link(node) else { return .neutral }
        if link.unit != "active" || link.alive == false { return .critical }
        return link.alive == true ? .normal : .warning
    }

    private func linkDetail(_ node: ChainConfig.Node) -> String? {
        if let error = state(node)?.error { return error }
        guard let link = link(node) else { return "связь не настроена" }
        if link.unit != "active" { return "связь: \(link.unit)" }
        if link.alive == false { return "egress не отвечает" }
        return link.delayMS > 0 ? "задержка \(link.delayMS) мс" : "связь работает"
    }
}

enum SurgeSnippet {
    static func text(port: Int, ingressHost: String) -> String {
        let hostRule = isIPv4(ingressHost) ? "IP-CIDR,\(ingressHost)/32,DIRECT,no-resolve" : "DOMAIN,\(ingressHost),DIRECT"
        return """
        [Proxy]
        Chain = socks5, 127.0.0.1, \(port)

        [Rule]
        # обязательно первыми: SSH самого VPS Manager до серверов не должен уходить в туннель
        PROCESS-NAME,VPSManager,DIRECT
        \(hostRule)
        # … ваши правила …
        FINAL,Chain
        """
    }

    private static func isIPv4(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { Int($0).map { (0...255).contains($0) } ?? false }
    }
}

extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
