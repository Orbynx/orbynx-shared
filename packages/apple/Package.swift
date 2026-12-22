// swift-tools-version: 6.0
import PackageDescription

// `cargo apple` generates the sources and the XCFramework. Run it before you use this package.
let package = Package(
    name: "OrbynxNoise",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "OrbynxNoise", targets: ["OrbynxNoise"]),
    ],
    targets: [
        .target(name: "OrbynxNoise", dependencies: ["OrbynxNoiseFFI"]),
        .binaryTarget(name: "OrbynxNoiseFFI", path: "OrbynxNoiseFFI.xcframework"),
    ]
)
