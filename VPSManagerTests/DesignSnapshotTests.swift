import AppKit
import SwiftData
import SwiftUI
import XCTest
@testable import VPSManager

/// Renders the server screens to PNG files in light and dark themes for visual review.
/// Skipped unless `VPSM_SNAPSHOTS=1` (run `TEST_RUNNER_VPSM_SNAPSHOTS=1 make test`).
@MainActor
final class DesignSnapshotTests: XCTestCase {
    private var outputDir: URL {
        URL(fileURLWithPath: ProcessInfo.processInfo.environment["VPSM_SNAPSHOT_DIR"] ?? "/tmp/vpsm-snapshots")
    }

    private func makeServices() throws -> AppServices {
        let schema = AppSchema.current
        let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        return AppServices(container: container, demo: true)
    }

    private func render<V: View>(_ view: V, name: String, scheme: ColorScheme, services: AppServices, size: CGSize) throws {
        let dark = scheme == .dark
        let content = view
            .environment(services)
            .frame(width: size.width, height: size.height, alignment: .top)

        let hosting = NSHostingView(rootView: content)
        hosting.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: hosting.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.backgroundColor = .windowBackgroundColor
        window.contentView = hosting
        window.setFrameOrigin(NSPoint(x: -20000, y: -20000)) // never shown, but laid out and drawn
        window.orderBack(nil)
        defer { window.orderOut(nil) }

        // Let SwiftUI lay out and Charts draw.
        RunLoop.current.run(until: Date().addingTimeInterval(0.6))
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))

        guard let rep = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) else {
            return XCTFail("no bitmap: \(name)")
        }
        hosting.cacheDisplay(in: hosting.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else { return XCTFail("render failed: \(name)") }
        try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)
        try png.write(to: outputDir.appendingPathComponent("\(name)-\(dark ? "dark" : "light").png"))
    }

    func testRenderScreens() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["VPSM_SNAPSHOTS"] == "1", "set VPSM_SNAPSHOTS=1")
        let services = try makeServices()
        let now = Date()

        func server(_ name: String) -> Server { Server(name: name, host: "203.0.113.10", username: "deploy") }
        func inject(_ state: ServerMonitorState, into server: Server) {
            services.monitoring.injectDemoState(state, for: server.id)
        }

        // 1. Mostly healthy, with a crashed container and a failed unit.
        let healthy = server("web-prod")
        inject(DemoData.webState(now: now), into: healthy)

        // 2. Resource problems: warning and critical colors; no Docker.
        let loaded = server("db-1")
        var heavy = DemoData.webState(now: now)
        var sample = heavy.history.last!
        sample.cpuPercent = 94
        sample.memUsed = UInt64(Double(sample.memTotal) * 0.82)
        sample.swapUsed = UInt64(Double(sample.swapTotal) * 0.8)
        sample.disks = [
            DiskUsage(filesystem: "/dev/vda1", mount: "/", total: 100 << 30, used: 78 << 30),
            DiskUsage(filesystem: "/dev/vdb1", mount: "/data", total: 100 << 30, used: 93 << 30),
        ]
        heavy.latest = sample
        heavy.dockerAvailability = .notInstalled
        heavy.containers = []
        heavy.failedUnits = []
        inject(heavy, into: loaded)

        // 3. Offline.
        let offline = server("backup-01")
        inject(DemoData.offlineState(now: now), into: offline)

        // 4. Docker with no containers; 5. docker unavailable.
        let empty = server("empty")
        var emptyState = DemoData.webState(now: now)
        emptyState.containers = []
        emptyState.failedUnits = []
        inject(emptyState, into: empty)

        let broken = server("broken-docker")
        var brokenState = DemoData.webState(now: now)
        brokenState.dockerAvailability = .unavailable("permission denied while trying to connect to the Docker daemon socket")
        brokenState.containers = []
        inject(brokenState, into: broken)

        for scheme in [ColorScheme.light, .dark] {
            try render(OverviewView(server: healthy), name: "overview-healthy", scheme: scheme, services: services, size: CGSize(width: 1000, height: 1500))
            try render(OverviewView(server: loaded), name: "overview-problems", scheme: scheme, services: services, size: CGSize(width: 1000, height: 1500))
            try render(OverviewView(server: offline), name: "overview-offline", scheme: scheme, services: services, size: CGSize(width: 1000, height: 1500))
            try render(DockerView(server: healthy), name: "docker-healthy", scheme: scheme, services: services, size: CGSize(width: 1000, height: 900))
            try render(DockerView(server: loaded), name: "docker-notinstalled", scheme: scheme, services: services, size: CGSize(width: 1000, height: 420))
            try render(DockerView(server: empty), name: "docker-empty", scheme: scheme, services: services, size: CGSize(width: 1000, height: 520))
            try render(DockerView(server: broken), name: "docker-unavailable", scheme: scheme, services: services, size: CGSize(width: 1000, height: 520))
        }
    }
}
