// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "fips-186-5",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "FIPS 186-5", targets: ["FIPS 186-5"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/nist", branch: "main"),
        .package(
            url: "https://github.com/rule-codes/fips-180-4",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/byte",
            branch: "main"
        ),
    ],
    targets: [
        .target(
            name: "FIPS 186-5",
            dependencies: [
                .product(name: "NIST", package: "nist"),
                .product(name: "FIPS 180-4", package: "fips-180-4"),
                .product(name: "Byte", package: "byte"),
            ]
        ),
        .testTarget(
            name: "FIPS 186-5 Tests",
            dependencies: [
                .target(name: "FIPS 186-5")
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
