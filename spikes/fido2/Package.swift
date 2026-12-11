// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "fido2-spike",
    platforms: [.macOS(.v15)],
    targets: [
        // Yubico libfido2 (BSD-2-Clause), the library OpenSSH uses for -sk keys.
        // Spike links the Homebrew build; a release would vendor and build it pinned (PLAN §7).
        .systemLibrary(name: "CFido2", pkgConfig: "libfido2", providers: [.brew(["libfido2"])]),
        .executableTarget(name: "fido2-spike", dependencies: ["CFido2"]),
    ],
    swiftLanguageModes: [.v5]
)
