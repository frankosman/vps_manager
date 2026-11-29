import SwiftUI

/// Rules of one node, edited as a local copy and sent to the server as a whole set (`rules replace --if-revision`),
/// then applied. The server is the source of truth: if someone changed the rules meanwhile, the save is refused
/// and the editor reloads.
struct RulesEditorView: View {
    @Environment(AppServices.self) private var services
    let server: ServerConfig
    let role: ChainRole

    @State private var loaded: RulesSet?
    @State private var targets: [String] = ["direct"]
    @State private var rules: [RoutingRule] = []
    @State private var defaultTarget = "direct"
    @State private var history: [HistoryEntry] = []
    @State private var loading = false
    @State private var busy = false
    @State private var error: String?
    @State private var notice: String?
    @State private var showHistory = false

    // New rule form.
    @State private var newMatch: RuleMatch = .domainSuffix
    @State private var newValue = ""
    @State private var newTarget = "direct"

    // Route check.
    @State private var routeQuery = ""
    @State private var routeAnswer: String?

    private var client: RulesdClient { RulesdClient(pool: services.pool) }

    private var isDirty: Bool {
        guard let loaded else { return false }
        return loaded.rules != rules || loaded.default != defaultTarget
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.spacing) {
            header
            if let notice {
                NoticeBanner(health: .normal, title: notice)
            }
            rulesTable
            addRow
            routeCheck
        }
        .task(id: server.id) { await reload() }
        .errorAlert(message: $error)
        .sheet(isPresented: $showHistory) { historySheet }
    }

    // MARK: Sections

    private var header: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Правила \(role.title) · \(server.name)").font(.headline)
                Text("Проверяются сверху вниз, срабатывает первое совпадение. Остальное идёт по маршруту по умолчанию.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if loading || busy { ProgressView().controlSize(.small) }
            Picker("По умолчанию", selection: $defaultTarget) {
                ForEach(targets, id: \.self) { Text($0).tag($0) }
            }
            .frame(width: 220)
            Button("История…") {
                Task { await loadHistory() }
            }
            Button("Отменить правки") { resetToLoaded() }
                .disabled(!isDirty || busy)
            Button("Применить") { Task { await save() } }
                .keyboardShortcut("s", modifiers: .command)
                .buttonStyle(.borderedProminent)
                .disabled(!isDirty || busy)
        }
    }

    private var rulesTable: some View {
        Group {
            if rules.isEmpty {
                PanelEmptyState(
                    title: "Правил нет",
                    message: "Весь трафик идёт по маршруту «\(defaultTarget)». Добавьте правило ниже.",
                    systemImage: "arrow.triangle.branch"
                )
                .panel()
            } else {
                List {
                    ForEach(Array(rules.enumerated()), id: \.element.id) { index, rule in
                        RuleRow(index: index, rule: binding(for: rule), targets: targets) {
                            rules.removeAll { $0.id == rule.id }
                        }
                    }
                    .onMove { rules.move(fromOffsets: $0, toOffset: $1) }
                }
                .listStyle(.inset(alternatesRowBackgrounds: true))
                .frame(minHeight: 220)
                .clipShape(RoundedRectangle(cornerRadius: Theme.cornerRadius, style: .continuous))
            }
        }
    }

    private var addRow: some View {
        HStack(spacing: 8) {
            Picker("", selection: $newMatch) {
                ForEach(RuleMatch.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .labelsHidden()
            .frame(width: 190)
            TextField(newMatch == .ipCIDR ? "203.0.113.0/24" : "example.com", text: $newValue)
                .textFieldStyle(.roundedBorder)
                .font(.body.monospaced())
                .onSubmit(addRule)
            Picker("", selection: $newTarget) {
                ForEach(targets, id: \.self) { Text($0).tag($0) }
            }
            .labelsHidden()
            .frame(width: 160)
            Button("Добавить", action: addRule)
                .disabled(RuleInput.normalize(newValue, match: newMatch) == nil)
        }
        .panel(padding: 10)
    }

    private var routeCheck: some View {
        HStack(spacing: 8) {
            Image(systemName: "questionmark.circle").foregroundStyle(.secondary)
            TextField("Куда пойдёт… (домен или IP)", text: $routeQuery)
                .textFieldStyle(.roundedBorder)
                .onSubmit { Task { await checkRoute() } }
            Button("Проверить") { Task { await checkRoute() } }
                .disabled(routeQuery.trimmingCharacters(in: .whitespaces).isEmpty)
            if let routeAnswer {
                Text(routeAnswer).font(.callout).textSelection(.enabled)
            }
        }
        .help("Проверяет применённые правила на сервере, не локальные правки")
    }

    private var historySheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("История применений · \(server.name)").font(.headline)
            if history.isEmpty {
                Text("Пусто").foregroundStyle(.secondary)
            }
            List(history) { entry in
                HStack {
                    VStack(alignment: .leading) {
                        Text(entry.date.map { $0.formatted(date: .abbreviated, time: .standard) } ?? entry.at)
                        Text("\(entry.rules) \(Format.plural(entry.rules, "правило", "правила", "правил")) · по умолчанию \(entry.default)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if entry.applied {
                        StatusPill(text: "работает сейчас", health: .normal)
                    } else {
                        Button("Откатить") { Task { await rollback(entry) } }
                            .disabled(busy)
                    }
                }
            }
            .frame(minHeight: 260)
            HStack {
                Spacer()
                Button("Закрыть") { showHistory = false }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 520, height: 420)
    }

    // MARK: Actions

    private func binding(for rule: RoutingRule) -> Binding<RoutingRule> {
        Binding(
            get: { rules.first { $0.id == rule.id } ?? rule },
            set: { new in
                if let index = rules.firstIndex(where: { $0.id == rule.id }) { rules[index] = new }
            }
        )
    }

    private func addRule() {
        guard let value = RuleInput.normalize(newValue, match: newMatch) else { return }
        let rule = RoutingRule(match: newMatch, value: value, outbound: newTarget)
        guard !rules.contains(where: { $0.id == rule.id }) else {
            error = "Такое правило уже есть"
            return
        }
        rules.append(rule)
        newValue = ""
    }

    private func resetToLoaded() {
        guard let loaded else { return }
        rules = loaded.rules
        defaultTarget = loaded.default
    }

    private func reload() async {
        loading = true
        defer { loading = false }
        do {
            async let node = client.node(on: server)
            async let set = client.rules(on: server)
            let (n, r) = try await (node, set)
            targets = n.targets
            loaded = r
            rules = r.rules
            defaultTarget = r.default
            if !targets.contains(newTarget) { newTarget = targets.first ?? "direct" }
        } catch {
            self.error = describe(error)
        }
    }

    private func save() async {
        guard let loaded else { return }
        busy = true
        defer { busy = false }
        do {
            _ = try await client.replaceRules(
                RulesReplacement(default: defaultTarget, rules: rules), ifRevision: loaded.revision, on: server
            )
            let applied = try await client.apply(on: server)
            notice = applied.warnings.isEmpty ? "Правила применены" : "Применено с предупреждениями: " + applied.warnings.joined(separator: "; ")
            await reload()
            services.chainStatus.refreshNow()
        } catch let failure as RulesdError where failure.code == "revision_conflict" {
            error = "Правила на сервере изменились, пока вы редактировали. Загружаю актуальную версию — повторите правки."
            await reload()
        } catch {
            self.error = describe(error)
            // replace may have succeeded and only apply failed: show what is on the server now.
            await reload()
        }
    }

    private func checkRoute() async {
        let query = routeQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return }
        do {
            let route = try await client.route(query, on: server)
            var text = route.match.map { "правило №\($0.index + 1) (\($0.rule.value))" } ?? "по умолчанию"
            text += " → \(route.outbound)"
            if let resolved = route.resolved, resolved != route.outbound { text += " → \(resolved)" }
            if let issue = route.resolvedError { text += " (\(issue))" }
            routeAnswer = text
        } catch {
            routeAnswer = describe(error)
        }
    }

    private func loadHistory() async {
        do {
            history = try await client.history(on: server).entries
            showHistory = true
        } catch {
            self.error = describe(error)
        }
    }

    private func rollback(_ entry: HistoryEntry) async {
        busy = true
        defer { busy = false }
        do {
            _ = try await client.rollback(to: entry.id, on: server)
            history = try await client.history(on: server).entries
            notice = "Откат выполнен"
            await reload()
            services.chainStatus.refreshNow()
        } catch {
            self.error = describe(error)
        }
    }
}

private struct RuleRow: View {
    let index: Int
    @Binding var rule: RoutingRule
    let targets: [String]
    let onDelete: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Text("\(index + 1)")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 22, alignment: .trailing)
            Text(rule.match.title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 140, alignment: .leading)
            Text(rule.value)
                .font(.body.monospaced())
                .textSelection(.enabled)
            Spacer()
            Picker("", selection: $rule.outbound) {
                ForEach(targets.contains(rule.outbound) ? targets : targets + [rule.outbound], id: \.self) { Text($0).tag($0) }
            }
            .labelsHidden()
            .frame(width: 150)
            Button(role: .destructive, action: onDelete) {
                Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
            .help("Удалить правило")
        }
        .padding(.vertical, 2)
    }
}

/// Client-side normalization mirroring the server (rules.NormalizeValue / NormalizeCIDR), so the user sees the final
/// value before saving. The server still validates everything.
enum RuleInput {
    static func normalize(_ raw: String, match: RuleMatch) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch match {
        case .domain, .domainSuffix:
            if value.hasSuffix(".") { value.removeLast() }
            if value.hasPrefix("*.") { value.removeFirst(2) }
            while value.hasPrefix(".") { value.removeFirst() }
            guard !value.isEmpty, value.count <= 253 else { return nil }
            let labels = value.split(separator: ".", omittingEmptySubsequences: false)
            for label in labels {
                guard !label.isEmpty, label.count <= 63, label.first != "-", label.last != "-",
                      label.allSatisfy({ ($0.isASCII && ($0.isLetter || $0.isNumber)) || $0 == "-" || $0 == "_" })
                else { return nil }
            }
            return value
        case .ipCIDR:
            guard !value.isEmpty, !value.contains(","), !value.contains(" ") else { return nil }
            let parts = value.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count <= 2, let address = parts.first, !address.isEmpty else { return nil }
            let isV6 = address.contains(":")
            if parts.count == 2 {
                guard let bits = Int(parts[1]), bits >= 0, bits <= (isV6 ? 128 : 32) else { return nil }
            }
            if !isV6 {
                let octets = address.split(separator: ".", omittingEmptySubsequences: false)
                guard octets.count == 4, octets.allSatisfy({ Int($0).map { (0...255).contains($0) } ?? false }) else { return nil }
            }
            // Masking to the network address is left to the server, which reports the normalized value back.
            return value
        }
    }
}
