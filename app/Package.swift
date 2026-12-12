// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Franger",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Franger", targets: ["Franger"]),
        .executable(name: "frangerctl", targets: ["FrangerCLI"]),
    ],
    dependencies: [
        // secp256k1 for the Dotenvx file format (CryptoKit has no secp256k1). MIT; wraps bitcoin-core/secp256k1.
        // Pinned exactly: crypto dependency changes are reviewed, never picked up automatically.
        .package(url: "https://github.com/21-DOT-DEV/swift-secp256k1", exact: "0.25.1"),
    ],
    targets: [
        // Read-only scanning and audit logic. No UI, no network.
        .target(name: "FrangerCore"),
        // SwiftUI app.
        .executableTarget(name: "Franger", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerMonitor"]),
        // Developer CLI: same core, text output. Useful for testing scans headlessly.
        .executableTarget(name: "FrangerCLI", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerMonitor"]),
        // Credential-access monitoring: eslogger provider, asset rules, correlation, baseline. No privileges of its own.
        .target(name: "FrangerMonitor"),
        // Secrets: Dotenvx-format encryption, key custody (recipients), migration and the scoped launcher.
        .target(name: "FrangerSecrets", dependencies: [.product(name: "P256K", package: "swift-secp256k1")]),
        .testTarget(name: "FrangerCoreTests", dependencies: ["FrangerCore"]),
        .testTarget(name: "FrangerMonitorTests", dependencies: ["FrangerMonitor"]),
        .testTarget(name: "FrangerSecretsTests", dependencies: ["FrangerSecrets"], resources: [.copy("dotenvx-vectors.json")]),
    ]
)
