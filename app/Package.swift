// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Franger",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Franger", targets: ["Franger"]),
        .executable(name: "frangerctl", targets: ["FrangerCLI"]),
    ],
    targets: [
        // Read-only scanning and audit logic. No UI, no network.
        .target(name: "FrangerCore"),
        // SwiftUI app.
        .executableTarget(name: "Franger", dependencies: ["FrangerCore"]),
        // Developer CLI: same core, text output. Useful for testing scans headlessly.
        .executableTarget(name: "FrangerCLI", dependencies: ["FrangerCore"]),
        .testTarget(name: "FrangerCoreTests", dependencies: ["FrangerCore"]),
    ]
)
