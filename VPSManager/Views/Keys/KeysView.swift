import AppKit
import SwiftData
import SwiftUI

struct KeysView: View {
    @Environment(AppServices.self) private var services
    @Query(sort: \SSHKeyRecord.createdAt, order: .reverse) private var keys: [SSHKeyRecord]
    @Query(sort: \Server.name) private var servers: [Server]

    @State private var selection: SSHKeyRecord.ID?
    @State private var showGenerate = false
    @State private var showImport = false
    @State private var showSystemKeys = false
    @State private var errorMessage: String?

    var body: some View {
        HSplitView {
            List(keys, selection: $selection) { key in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Image(systemName: "key.horizontal")
                        Text(key.name).font(.body.weight(.medium))
                        Text(key.typeLabel)
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .background(.quaternary, in: Capsule())
                    }
                    Text(key.fingerprint)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .tag(key.id)
                .padding(.vertical, 2)
            }
            .frame(minWidth: 280, idealWidth: 340)
            .overlay {
                if keys.isEmpty {
                    ContentUnavailableView(
                        "Нет ключей",
                        systemImage: "key.horizontal",
                        description: Text("Сгенерируйте новый ed25519-ключ или импортируйте существующий.")
                    )
                }
            }

            Group {
                if let key = keys.first(where: { $0.id == selection }) {
                    KeyDetailView(key: key, servers: servers, onDeleted: { selection = nil })
                } else {
                    ContentUnavailableView("Выберите ключ", systemImage: "key")
                }
            }
            .frame(minWidth: 380)
        }
        .navigationTitle("SSH-ключи")
        .toolbar {
            ToolbarItemGroup {
                Button { showGenerate = true } label: {
                    Label("Сгенерировать", systemImage: "wand.and.stars")
                }
                Button { showSystemKeys = true } label: {
                    Label("Ключи macOS", systemImage: "macwindow")
                }
                Button { showImport = true } label: {
                    Label("Импорт", systemImage: "square.and.arrow.down")
                }
            }
        }
        .sheet(isPresented: $showGenerate) {
            GenerateKeySheet { selection = $0.id }
        }
        .sheet(isPresented: $showImport) {
            ImportKeySheet { selection = $0.id }
        }
        .sheet(isPresented: $showSystemKeys) {
            SystemKeysSheet { selection = $0.id }
        }
        .errorAlert(message: $errorMessage)
    }
}

// MARK: - Detail

struct KeyDetailView: View {
    @Environment(AppServices.self) private var services
    let key: SSHKeyRecord
    let servers: [Server]
    var onDeleted: () -> Void

    @State private var busy = false
    @State private var errorMessage: String?
    @State private var infoMessage: String?
    @State private var showRename = false
    @State private var newName = ""
    @State private var confirmDelete = false
    @State private var serverForInstall: Server.ID?
    @State private var serverForRotate: Server.ID?
    @State private var showExport = false

    private var installedServers: [Server] {
        servers.filter { key.installedOn.contains($0.id) }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    VStack(alignment: .leading) {
                        Text(key.name).font(.title2.bold())
                        Text("\(key.typeLabel) · создан \(key.createdAt.formatted(date: .abbreviated, time: .shortened))")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if busy { ProgressView().controlSize(.small) }
                }

                SectionCard(title: "Отпечаток") {
                    HStack {
                        Text(key.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                        Spacer()
                        Button("Копировать") { copyToClipboard(key.fingerprint) }
                    }
                }

                SectionCard(title: "Публичный ключ") {
                    Text(key.publicKey)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button("Копировать публичный ключ") { copyToClipboard(key.publicKey) }
                }

                SectionCard(title: "Файл в ~/.ssh") {
                    sshFileSection
                }

                SectionCard(title: "Установлен на серверах") {
                    if installedServers.isEmpty {
                        Text("Не установлен ни на одном сервере.").foregroundStyle(.secondary)
                    }
                    ForEach(installedServers) { server in
                        HStack {
                            Image(systemName: "server.rack")
                            VStack(alignment: .leading) {
                                Text(server.name)
                                Text(server.config.address).font(.caption).foregroundStyle(.secondary)
                            }
                            if server.keyID == key.id {
                                Text("используется для входа")
                                    .font(.caption2)
                                    .padding(.horizontal, 6)
                                    .background(.green.opacity(0.2), in: Capsule())
                            }
                            Spacer()
                            Button("Отозвать", role: .destructive) { revoke(from: server) }
                                .disabled(busy || server.keyID == key.id)
                        }
                    }
                }

                SectionCard(title: "Действия на серверах") {
                    let candidates = servers.filter { !key.installedOn.contains($0.id) }
                    HStack {
                        Picker("Установить на", selection: $serverForInstall) {
                            Text("Выберите сервер").tag(Server.ID?.none)
                            ForEach(candidates) { Text($0.name).tag(Server.ID?.some($0.id)) }
                        }
                        Button("Установить") { install() }
                            .disabled(busy || serverForInstall == nil)
                    }
                    let rotateCandidates = servers.filter { $0.keyID != key.id }
                    HStack {
                        Picker("Сделать ключом входа на", selection: $serverForRotate) {
                            Text("Выберите сервер").tag(Server.ID?.none)
                            ForEach(rotateCandidates) { Text($0.name).tag(Server.ID?.some($0.id)) }
                        }
                        Button("Ротация") { rotate() }
                            .disabled(busy || serverForRotate == nil)
                    }
                    Text("Ротация: ключ ставится на сервер, проверяется вход по нему, затем старый ключ входа удаляется с сервера.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                HStack {
                    Button("Переименовать") {
                        newName = key.name
                        showRename = true
                    }
                    Button("Удалить ключ", role: .destructive) { confirmDelete = true }
                }
            }
            .padding(20)
        }
        .alert("Переименовать ключ", isPresented: $showRename) {
            TextField("Название", text: $newName)
            Button("Сохранить") {
                let name = newName.trimmingCharacters(in: .whitespaces)
                guard !name.isEmpty else { return }
                do { try services.keyManager.rename(key, to: name) } catch { errorMessage = describe(error) }
            }
            Button("Отмена", role: .cancel) {}
        }
        .confirmationDialog(
            "Удалить ключ «\(key.name)»?",
            isPresented: $confirmDelete,
            titleVisibility: .visible
        ) {
            Button("Удалить из Keychain", role: .destructive) {
                do {
                    try services.keyManager.delete(key)
                    onDeleted()
                } catch {
                    errorMessage = describe(error)
                }
            }
        } message: {
            Text(key.sshFilePath == nil
                 ? "Приватный ключ будет удалён безвозвратно. С серверов он удалён не будет."
                 : "Приватный ключ будет удалён из приложения безвозвратно. С серверов он удалён не будет, файл в ~/.ssh тоже останется.")
        }
        .sheet(isPresented: $showExport) {
            ExportKeySheet(key: key) { message in infoMessage = message }
        }
        .errorAlert(message: $errorMessage)
        .alert("Готово", isPresented: Binding(get: { infoMessage != nil }, set: { if !$0 { infoMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(infoMessage ?? "")
        }
    }

    @ViewBuilder
    private var sshFileSection: some View {
        switch services.keyManager.sshFileStatus(key) {
        case nil:
            Text("Ключ хранится только в приложении. Выгрузите его, чтобы подключаться командой ssh из терминала этого Mac.")
                .foregroundStyle(.secondary)
            Button("Выгрузить в ~/.ssh…") { showExport = true }
                .disabled(busy)
        case .current(let url)?:
            fileRow(url, status: "актуален", color: .green)
            Text("При ротации, которая выводит этот ключ из употребления, файл перезаписывается новым ключом (копия старого сохраняется).")
                .font(.caption)
                .foregroundStyle(.secondary)
        case .changed(let url)?:
            fileRow(url, status: "в файле другой ключ", color: .orange)
            Text("Файл изменён вне приложения, поэтому при ротации он не будет перезаписан.")
                .font(.caption)
                .foregroundStyle(.secondary)
        case .missing(let url)?:
            fileRow(url, status: "файла нет", color: .orange)
        }
    }

    private func fileRow(_ url: URL, status: String, color: Color) -> some View {
        HStack {
            Image(systemName: "doc.badge.gearshape")
            Text(SSHDirectoryExporter.displayPath(url)).font(.body.monospaced()).textSelection(.enabled)
            Text(status)
                .font(.caption2)
                .padding(.horizontal, 6)
                .background(color.opacity(0.2), in: Capsule())
            Spacer()
            if FileManager.default.fileExists(atPath: url.path) {
                Button("Показать в Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
            }
            Button("Отвязать") {
                do { try services.keyManager.unlinkSSHFile(key) } catch { errorMessage = describe(error) }
            }
            .help("Приложение забудет про этот файл; сам файл останется на месте.")
        }
    }

    // MARK: Actions

    private func install() {
        guard let id = serverForInstall, let server = servers.first(where: { $0.id == id }) else { return }
        run {
            try await services.keyManager.install(key, on: server)
            serverForInstall = nil
            infoMessage = "Ключ установлен на «\(server.name)»."
        }
    }

    private func revoke(from server: Server) {
        run {
            try await services.keyManager.revoke(key, from: server)
            infoMessage = "Ключ удалён с «\(server.name)»."
        }
    }

    private func rotate() {
        guard let id = serverForRotate, let server = servers.first(where: { $0.id == id }) else { return }
        run {
            let result = try await services.keyManager.rotate(server: server, to: key)
            serverForRotate = nil
            let summary = result.warning
                ?? (result.oldKeyRevoked
                    ? "Ротация выполнена: «\(server.name)» теперь использует этот ключ, старый удалён с сервера."
                    : "Ротация выполнена: «\(server.name)» теперь использует этот ключ.")
            infoMessage = [summary, result.fileNote].compactMap { $0 }.joined(separator: "\n\n")
        }
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        busy = true
        Task {
            defer { busy = false }
            do { try await work() } catch { errorMessage = describe(error) }
        }
    }
}

// MARK: - Sheets

/// Writes the key into `~/.ssh` with a passphrase kept in the macOS Keychain.
struct ExportKeySheet: View {
    @Environment(AppServices.self) private var services
    @Environment(\.dismiss) private var dismiss
    let key: SSHKeyRecord
    var onDone: (String) -> Void

    @State private var fileName = ""
    @State private var ownPassphrase = false
    @State private var passphrase = ""
    @State private var passphraseRepeat = ""
    @State private var configureUseKeychain = true
    @State private var configAlreadySet = false
    @State private var busy = false
    @State private var errorMessage: String?

    private var passphraseProblem: String? {
        guard ownPassphrase else { return nil }
        if passphrase.count < 8 { return "Не короче 8 символов." }
        if passphrase != passphraseRepeat { return "Пароли не совпадают." }
        return nil
    }

    var body: some View {
        Form {
            Section {
                LabeledContent("Файл") {
                    HStack(spacing: 2) {
                        Text("~/.ssh/").foregroundStyle(.secondary)
                        TextField("", text: $fileName).labelsHidden()
                    }
                }
                Text("Будут созданы ~/.ssh/\(fileName.isEmpty ? "…" : fileName) (права 600) и .pub. Существующие файлы не перезаписываются.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Passphrase") {
                Toggle("Задать свой passphrase", isOn: $ownPassphrase)
                if ownPassphrase {
                    SecureField("Passphrase", text: $passphrase)
                    SecureField("Ещё раз", text: $passphraseRepeat)
                    if let passphraseProblem { Text(passphraseProblem).font(.caption).foregroundStyle(.red) }
                } else {
                    Text("Будет сгенерирован случайный passphrase. Он хранится только в связке ключей macOS — вводить его не нужно.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text("Файл всегда шифруется; passphrase сохраняется в связке ключей macOS, там же, где его хранит ssh-add --apple-use-keychain.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("~/.ssh/config") {
                if configAlreadySet {
                    Label("UseKeychain уже настроен в ~/.ssh/config", systemImage: "checkmark.circle")
                        .foregroundStyle(.secondary)
                } else {
                    Toggle("Добавить UseKeychain yes в ~/.ssh/config", isOn: $configureUseKeychain)
                    Text(configureUseKeychain
                         ? "В конец файла добавится блок «Host * / UseKeychain yes / AddKeysToAgent yes» (с копией прежнего файла). Тогда ssh возьмёт passphrase из связки ключей сам."
                         : "Без UseKeychain ssh будет спрашивать passphrase при каждом подключении\(ownPassphrase ? "" : " — а сгенерированный passphrase вы не знаете").")
                        .font(.caption)
                        .foregroundStyle(configureUseKeychain || ownPassphrase ? Color.secondary : Color.orange)
                }
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }
                Button("Выгрузить", action: export)
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || fileName.trimmingCharacters(in: .whitespaces).isEmpty || passphraseProblem != nil)
            }
        }
        .formStyle(.grouped)
        .frame(width: 520)
        .onAppear {
            fileName = services.keyManager.suggestedFileName(for: key)
            configAlreadySet = services.keyManager.sshConfigUsesKeychain()
        }
        .errorAlert(message: $errorMessage)
    }

    private func export() {
        busy = true
        Task {
            defer { busy = false }
            do {
                let summary = try await services.keyManager.exportToSSHDirectory(
                    key,
                    fileName: fileName,
                    passphrase: ownPassphrase ? passphrase : nil,
                    configureUseKeychain: !configAlreadySet && configureUseKeychain
                )
                let path = SSHDirectoryExporter.displayPath(summary.written.privateKey)
                var lines = ["Ключ выгружен в \(path), passphrase сохранён в связке ключей macOS."]
                switch summary.config {
                case .added(let backup)?:
                    lines.append("В ~/.ssh/config добавлен UseKeychain yes" + (backup.map { " (копия: \(SSHDirectoryExporter.displayPath($0)))." } ?? "."))
                case .alreadyConfigured?, nil:
                    break
                }
                lines.append("Подключение: ssh -i \(path) пользователь@сервер. При первом использовании macOS может спросить разрешение для ssh на чтение связки ключей — нажмите «Разрешать всегда».")
                onDone(lines.joined(separator: "\n\n"))
                dismiss()
            } catch {
                errorMessage = describe(error)
            }
        }
    }
}

struct GenerateKeySheet: View {
    @Environment(AppServices.self) private var services
    @Environment(\.dismiss) private var dismiss
    var onCreated: (SSHKeyRecord) -> Void

    @State private var name = ""
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section {
                TextField("Название", text: $name, prompt: Text("например, macbook-2026"))
                Text("Будет создан ключ ed25519. Приватная часть сохраняется только в Keychain.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }
                Button("Сгенерировать") {
                    do {
                        let key = try services.keyManager.generate(name: name.trimmingCharacters(in: .whitespaces))
                        onCreated(key)
                        dismiss()
                    } catch {
                        errorMessage = describe(error)
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
        .errorAlert(message: $errorMessage)
    }
}

struct ImportKeySheet: View {
    @Environment(AppServices.self) private var services
    @Environment(\.dismiss) private var dismiss
    var initialURL: URL?
    var onImported: (SSHKeyRecord) -> Void

    init(initialURL: URL? = nil, onImported: @escaping (SSHKeyRecord) -> Void) {
        self.initialURL = initialURL
        self.onImported = onImported
    }

    @State private var candidates: [URL] = []
    @State private var fileURL: URL?
    @State private var name = ""
    @State private var passphrase = ""
    @State private var needsPassphrase = false
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section("Файл приватного ключа") {
                if !candidates.isEmpty {
                    Picker("Из ~/.ssh", selection: $fileURL) {
                        Text("—").tag(URL?.none)
                        ForEach(candidates, id: \.self) { Text($0.lastPathComponent).tag(URL?.some($0)) }
                    }
                }
                HStack {
                    Text(fileURL?.path ?? "Файл не выбран")
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    Button("Выбрать файл…", action: chooseFile)
                }
            }
            Section {
                TextField("Название", text: $name)
                if needsPassphrase {
                    SecureField("Passphrase ключа", text: $passphrase)
                    if let fileURL {
                        Button("Взять из связки ключей macOS") { fillPassphrase(for: fileURL) }
                    }
                }
                Text("Поддерживаются ключи ed25519 и RSA в формате OpenSSH. Ключ копируется в Keychain; исходный файл не изменяется.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Отмена", role: .cancel) { dismiss() }
                Button("Импортировать", action: doImport)
                    .keyboardShortcut(.defaultAction)
                    .disabled(fileURL == nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 500)
        .onAppear {
            candidates = services.keyManager.candidatesInSSHDirectory()
            if fileURL == nil, let initialURL { fileURL = initialURL }
        }
        .onChange(of: fileURL) { _, url in
            guard let url else { return }
            if name.isEmpty { name = url.lastPathComponent }
            do {
                needsPassphrase = try services.keyManager.isEncrypted(fileAt: url)
            } catch {
                needsPassphrase = false
                errorMessage = describe(error)
            }
        }
        .errorAlert(message: $errorMessage)
    }

    private func fillPassphrase(for url: URL) {
        if let saved = SSHKeychainPassphrase.lookup(forKeyAt: url) {
            passphrase = saved
        } else {
            errorMessage = "В связке ключей macOS нет сохранённого passphrase для этого файла. Его сохраняет команда ssh-add --apple-use-keychain."
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        if panel.runModal() == .OK { fileURL = panel.url }
    }

    private func doImport() {
        guard let fileURL else { return }
        do {
            let key = try services.keyManager.importKey(
                from: fileURL,
                name: name.trimmingCharacters(in: .whitespaces),
                passphrase: passphrase
            )
            onImported(key)
            dismiss()
        } catch {
            errorMessage = describe(error)
        }
    }
}
