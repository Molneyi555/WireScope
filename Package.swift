// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WireScopeMac",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "WireScope", targets: ["WireScopeMac"])
    ],
    targets: [
        .executableTarget(
            name: "WireScopeMac",
            path: "macapp/Sources/WireScopeMac",
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "WireScopeMacTests",
            dependencies: ["WireScopeMac"],
            path: "macapp/Tests/WireScopeMacTests"
        )
    ]
)
