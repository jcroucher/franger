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
        .executableTarget(name: "Franger", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerMonitor"],
                          // Brand images, derived from Resources/Brand by scripts/make-brand-assets.swift.
                          resources: [.copy("Resources")]),
        // Developer CLI: same core, text output. Useful for testing scans headlessly.
        .executableTarget(name: "FrangerCLI", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerFIDO2", "FrangerMonitor"]),
        // YubiKey over Yubico libfido2 (BSD-2-Clause; what OpenSSH uses for -sk keys). Development links
        // Homebrew's build; a release vendors and pins it (PLAN §7). Only the CLI links it for now.
        .systemLibrary(name: "CFido2", pkgConfig: "libfido2", providers: [.brew(["libfido2"])]),
        .target(name: "FrangerFIDO2", dependencies: ["CFido2", "FrangerSecrets"]),
        // Credential-access monitoring: eslogger provider, asset rules, correlation, baseline. No privileges of its own.
        .target(name: "FrangerMonitor"),
        // Secrets: Dotenvx-format encryption, key custody (recipients), migration and the scoped launcher.
        .target(name: "FrangerSecrets", dependencies: [.product(name: "P256K", package: "swift-secp256k1")]),
        .testTarget(name: "FrangerCoreTests", dependencies: ["FrangerCore"]),
        .testTarget(name: "FrangerMonitorTests", dependencies: ["FrangerMonitor"]),
        .testTarget(name: "FrangerSecretsTests", dependencies: ["FrangerSecrets"], resources: [.copy("dotenvx-vectors.json")]),
    ]
)
