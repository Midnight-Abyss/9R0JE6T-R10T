// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ReverseForge",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        .library(name: "ReverseForge", targets: ["ReverseForge"])
    ],
    targets: [
        .binaryTarget(
            name: "ReverseForgeCore",
            path: "Artifacts/ReverseForgeCore.xcframework"
        ),
        .target(
            name: "ReverseForge",
            dependencies: ["ReverseForgeCore"]
        ),
        .testTarget(
            name: "ReverseForgeTests",
            dependencies: ["ReverseForge"]
        )
    ]
)
