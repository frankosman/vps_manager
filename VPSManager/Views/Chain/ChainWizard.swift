import SwiftData
import SwiftUI

/// Creates (or edits) the chain: which server is the ingress, which are egress and in what order, the proxy for
/// egress nodes and the local port for Surge. Saving starts the deploy right away.
struct ChainWizard: View {
    @Environment(AppServices.self) private var services
    @Environment(\.modelContext) private var context
    @Environment(\.dismiss) private var dismiss
    @Query(sort: \Server.name) private var servers: [Server]

    /// nil — create a new chain.
    let chain: Chain?
    let onSaved: (Chain) -> Void

    @State private var name = "Основная"
    @State private var ingressID: UUID?
    @State private var egressIDs: [UUID] = []
    @State private var proxyURL = ""
    @State private var localPort = 1080
    @State private var autoStart = true
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(chain == nil ? "Новая цепочка" : "Изменить цепочку")
                .font(.title2.weight(.semibold))
                .padding([.horizontal, .top], 20)
            Form {
                Section {
                    TextField("Название", text: $name)
                }
                Section {
                    Picker("Ingress", selection: $ingressID) {
                        Text("Не выбран").tag(UUID?.none)
                        ForEach(eligible) { server in
                            Text("\(server.name) — \(server.host)").tag(UUID?.some(server.id))
                        }
                    }
                } header: {
                    Text("Первый узел")
                } footer: {
                    Text("Сюда подключается Mac. Правила ingress решают, что идёт напрямую, а что дальше на egress.")
                }
                Section {
                    ForEach(eligible.filter { $0.id != ingressID }) { server in
                        Toggle(isOn: egressBinding(server.id)) {
                            HStack {
                                Text(server.name)
                                Text(server.host).foregroundStyle(.secondary).font(.caption.monospaced())
                                Spacer()
                                if let index = egressIDs.firstIndex(of: server.id) {
                                    Text(index == 0 ? "основной" : "резерв \(index)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Egress")
                } footer: {
                    Text("Порядок выбора = порядок в группе fallback: работает первый живой, остальные — резерв.")
                }
                Section {
                    SecureField("http://user:pass@host:port или socks5://…", text: $proxyURL)
                } header: {
                    Text("Прокси для выхода proxy на egress (необязательно)")
                } footer: {
                    Text("Хранится в связке ключей macOS и на egress в /etc/selfvpn/env (0640). В журнал и вывод не попадает.")
                }
                Section {
                    Stepper(value: $localPort, in: 1024...65535) {
                        LabeledContent("Порт для Surge", value: "127.0.0.1:\(localPort)")
                    }
                    Toggle("Включать туннель при запуске приложения", isOn: $autoStart)
                }
                if !hiddenServers.isEmpty {
                    Section {
                        Text("Без подтверждённого ключа сервера: " + hiddenServers.map(\.name).joined(separator: ", ")
                            + ". Откройте сервер и подключитесь к нему один раз.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(chain == nil ? "Создать и установить" : "Сохранить и обновить") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(ingressID == nil || egressIDs.isEmpty || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .padding(20)
        }
        .frame(width: 560, height: 680)
        .onAppear(perform: load)
        .errorAlert(message: $error)
    }

    /// Only servers whose host key is confirmed: the deploy and the tunnel never ask about keys in the background.
    private var eligible: [Server] { servers.filter { $0.hostKey != nil } }
    private var hiddenServers: [Server] { servers.filter { $0.hostKey == nil } }

    private func egressBinding(_ id: UUID) -> Binding<Bool> {
        Binding(
            get: { egressIDs.contains(id) },
            set: { on in
                if on { if !egressIDs.contains(id) { egressIDs.append(id) } } else { egressIDs.removeAll { $0 == id } }
            }
        )
    }

    private func load() {
        guard let chain else { return }
        name = chain.name
        localPort = chain.localSocksPort
        autoStart = chain.tunnelAutoStart
        let nodes = (try? context.fetch(FetchDescriptor<ChainNode>()))?.filter { $0.chainID == chain.id } ?? []
        ingressID = nodes.first { $0.role == .ingress }?.serverID
        egressIDs = nodes.filter { $0.role == .egress }.sorted { $0.order < $1.order }.map(\.serverID)
        proxyURL = services.proxyURL(for: chain.id) ?? ""
    }

    private func save() {
        guard let ingressID else { return }
        let target = chain ?? Chain(name: name)
        if chain == nil { context.insert(target) }
        target.name = name.trimmingCharacters(in: .whitespaces)
        target.localSocksPort = localPort
        target.tunnelAutoStart = autoStart

        let existing = (try? context.fetch(FetchDescriptor<ChainNode>()))?.filter { $0.chainID == target.id } ?? []
        // Keep link names stable for egress nodes that stay in the chain: the ingress already has units for them.
        var linkNames: [UUID: String] = [:]
        for node in existing where node.role == .egress { linkNames[node.serverID] = node.linkName }
        var used = Set(linkNames.values)
        for node in existing { context.delete(node) }

        context.insert(ChainNode(chainID: target.id, serverID: ingressID, role: .ingress))
        for (index, serverID) in egressIDs.enumerated() {
            var link = linkNames[serverID]
            if link == nil {
                var n = 1
                while used.contains("egress-\(n)") { n += 1 }
                link = "egress-\(n)"
                used.insert(link!)
            }
            context.insert(ChainNode(chainID: target.id, serverID: serverID, role: .egress, order: index, linkName: link))
        }
        do {
            try context.save()
        } catch {
            self.error = describe(error)
            return
        }
        services.setProxyURL(proxyURL.trimmingCharacters(in: .whitespacesAndNewlines), for: target.id)
        services.chainDidChange()
        onSaved(target)
        dismiss()
    }
}
