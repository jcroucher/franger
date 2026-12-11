// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "es-spike",
    platforms: [.macOS(.v15)],
    targets: [
        .executableTarget(name: "es-spike")
    ],
    swiftLanguageModes: [.v5] // spike uses simple global state; not production code
)
