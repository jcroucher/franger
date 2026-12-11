// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "auth-spike",
    platforms: [.macOS(.v15)],
    targets: [
        .executableTarget(
            name: "auth-spike",
            linkerSettings: [
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("Security"),
                .linkedFramework("CryptoTokenKit"),
            ]
        )
    ]
)
