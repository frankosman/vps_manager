import SwiftData
import SwiftUI

@main
struct VPSManagerApp: App {
    private let container: ModelContainer
    @State private var services: AppServices

    init() {
        let schema = AppSchema.current
        do {
            // `--demo`: in-memory store with fake servers, so the UI can be reviewed without touching real data.
            let demo = DemoData.isEnabled
            let configuration = demo ? ModelConfiguration(isStoredInMemoryOnly: true) : ModelConfiguration()
            let container = try ModelContainer(for: schema, configurations: configuration)
            if demo { DemoData.seed(container.mainContext) }
            let services = AppServices(container: container, demo: demo)
            if demo { DemoData.populate(services.monitoring) }
            self.container = container
            _services = State(initialValue: services)
        } catch {
            fatalError("Не удалось открыть хранилище SwiftData: \(error)")
        }
    }

    var body: some Scene {
        WindowGroup("VPS Manager", id: "main") {
            ContentView()
                .environment(services)
        }
        .modelContainer(container)
        .defaultSize(width: 1200, height: 780)

        Settings {
            SettingsView()
        }

        // Chain client: on/off for the Surge tunnel and the chain at a glance.
        MenuBarExtra {
            ChainMenuPanel()
                .environment(services)
                .modelContainer(container)
        } label: {
            ChainMenuLabel()
                .environment(services)
        }
        .menuBarExtraStyle(.window)

        MenuBarExtra {
            MenuBarContent()
                .environment(services)
                .modelContainer(container)
        } label: {
            MenuBarLabel()
                .environment(services)
                .modelContainer(container)
        }
    }
}
