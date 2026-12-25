// swift-tools-version: 6.0
import PackageDescription

// `cargo apple` generates OrbynxNoise and its XCFramework, and `cargo proto` generates
// OrbynxProtocol. Run both before you use this package.
let package = Package(
    name: "OrbynxShared",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "OrbynxNoise", targets: ["OrbynxNoise"]),
        .library(name: "OrbynxProtocol", targets: ["OrbynxProtocol"]),
    ],
    dependencies: [
        // Keep this version the same as SWIFT_PROTOBUF_VERSION in xtask/src/main.rs.
        .package(url: "https://github.com/apple/swift-protobuf", exact: "1.44.0"),
    ],
    targets: [
        .target(name: "OrbynxNoise", dependencies: ["OrbynxNoiseFFI"]),
        .binaryTarget(name: "OrbynxNoiseFFI", path: "OrbynxNoiseFFI.xcframework"),
        .target(name: "OrbynxProtocol", dependencies: [.product(name: "SwiftProtobuf", package: "swift-protobuf")]),
    ]
)
