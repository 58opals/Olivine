// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "OlivineMac",
    platforms: [.macOS("27.3")],
    targets: [
        .executableTarget(
            name: "OlivineApp",
            path: ".",
            exclude: ["BackupHandoff-Info.plist", "BackupHandoff-Workflows", "Olivine-Info.plist", "Tests"],
            sources: [
                "OlivineApp.swift", "WalletSession.swift", "MonitorViews.swift", "ActivityViews.swift",
                "AgentEnrollmentViews.swift", "LocalAgentView.swift", "RecoveryWordEntry.swift", "RecoveryWordEntryView.swift",
                "OwnerWalletAccess.swift", "ManagementViews.swift", "OwnerRecoveryView.swift"
            ],
            resources: [.copy("english.txt")]
        ),
        .testTarget(
            name: "OlivineAppTests",
            dependencies: ["OlivineApp"],
            path: "Tests"
        ),
    ]
)
