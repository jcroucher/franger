// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Franger",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Franger", targets: ["Franger"]),
        .executable(name: "frangerctl", targets: ["FrangerCLI"]),
        .executable(name: "franger-es", targets: ["FrangerESHost"]),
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
        .executableTarget(name: "Franger", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerMonitor", "FrangerAgent"],
                          // Brand images, derived from Resources/Brand by scripts/make-brand-assets.swift.
                          resources: [.copy("Resources")]),
        // Developer CLI: same core, text output. Useful for testing scans headlessly.
        .executableTarget(name: "FrangerCLI", dependencies: ["FrangerCore", "FrangerSecrets", "FrangerFIDO2", "FrangerMonitor", "FrangerAgent"]),
        // YubiKey over Yubico libfido2 (BSD-2-Clause; what OpenSSH uses for -sk keys). Development links
        // Homebrew's build; a release vendors and pins it (PLAN §8). Only the CLI links it for now.
        .systemLibrary(name: "CFido2", pkgConfig: "libfido2", providers: [.brew(["libfido2"])]),
        .target(name: "FrangerFIDO2", dependencies: ["CFido2", "FrangerSecrets"]),
        // Credential-access monitoring: eslogger provider, asset rules, correlation, baseline. No privileges of its own.
        .target(name: "FrangerMonitor"),
        // Native Endpoint Security client (PLAN §7.1): full mode (Apple's entitlement) and developer mode (SIP off).
        .target(name: "FrangerES", dependencies: ["FrangerMonitor"],
                linkerSettings: [.linkedLibrary("EndpointSecurity")]),
        // franger-es: runs the client as root and streams pre-filtered events to `frangerctl monitor --native-stdin`.
        .executableTarget(name: "FrangerESHost", dependencies: ["FrangerES", "FrangerMonitor"]),
        // Franger's own SSH agent (docs/ssh/plan.md phase 4): protocol, policy, approvals, signing log. Kept apart
        // from scanning and monitoring; key providers plug in (Secure Enclave in phase 5).
        .target(name: "FrangerAgent", dependencies: ["FrangerCore"], linkerSettings: [.linkedLibrary("bsm")]),
        // Session broker core (PLAN §6, M5): challenges bound to the exact action and caller, scoped grants, evidence.
        .target(name: "FrangerBroker", dependencies: ["FrangerAgent", "FrangerCore"]),
        // Secrets: Dotenvx-format encryption, key custody (recipients), migration and the scoped launcher.
        .target(name: "FrangerSecrets", dependencies: [.product(name: "P256K", package: "swift-secp256k1")]),
        .testTarget(name: "FrangerCoreTests", dependencies: ["FrangerCore"], exclude: ["CodeRuleFixtures"]),
        .testTarget(name: "FrangerBrokerTests", dependencies: ["FrangerBroker", "FrangerAgent", "FrangerCore"]),
        .testTarget(name: "FrangerAgentTests", dependencies: ["FrangerAgent", "FrangerCore"]),
        .testTarget(name: "FrangerMonitorTests", dependencies: ["FrangerMonitor"]),
        .testTarget(name: "FrangerSecretsTests", dependencies: ["FrangerSecrets"], resources: [.copy("dotenvx-vectors.json")]),
    ]
)
