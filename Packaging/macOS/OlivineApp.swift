import SwiftUI

@main
struct OlivineApp: App {
    @State private var monitor = WalletSession(
        usesProtectedLaunch: CommandLine.arguments.contains("--protected-wallet-stream")
    )
    @State private var navigation = MonitorWindowNavigation()

    var body: some Scene {
        Window("Olivine", id: "wallet") {
            ZStack {
                if monitor.usesProtectedLaunch && !monitor.isOpen {
                    if let error = monitor.error {
                        Text(error).padding()
                    } else {
                        ProgressView("Verifying the protected launch…").padding()
                    }
                } else {
                    MonitorWindow(session: monitor, navigation: $navigation)
                }
            }
            .task { monitor.start() }
            .onDisappear {
                navigation = MonitorWindowNavigation()
                monitor.stop()
            }
        }
        .restorationBehavior(monitor.usesProtectedLaunch ? .disabled : .automatic)
        .windowToolbarStyle(.unified)
        .windowToolbarLabelStyle(fixed: .iconOnly)
        .windowResizability(.contentMinSize)
        .commands {
            SidebarCommands()
            CommandGroup(after: .newItem) {
                Button("Add Agent…", systemImage: "plus") { navigation.sheet = .addAgent }
                    .disabled(navigation.sheet != nil || !monitor.isOpen || monitor.isBusy)
            }
            CommandGroup(after: .textEditing) {
                Button("Find in Activity…") { navigation.browsing.isSearching = true }
                    .keyboardShortcut("f", modifiers: .command)
                    .disabled(navigation.sheet != nil || navigation.pane != .activity
                              || (monitor.monitor == nil && monitor.allActivity?.accounts.isEmpty != false))
            }
            CommandMenu("Management") {
                ForEach(MonitorManagementRoute.allCases) { route in
                    Button("\(route.title)…") { navigation.sheet = .management(route) }
                        .disabled(navigation.sheet != nil || (monitor.usesProtectedLaunch && !monitor.isOpen))
                        .disabled(route == .stopAccess && (monitor.usesProtectedLaunch || monitor.monitor?.localWallet != true))
                }
            }
        }
    }
}

struct RecoveryReveal {
    private var pending: UUID?
    var backup: RecoveryBackup?

    mutating func begin() -> UUID {
        let request = UUID()
        pending = request
        backup = nil
        return request
    }

    mutating func finish(_ words: RecoveryBackup?, for request: UUID, active: Bool) {
        guard pending == request else { return }
        pending = nil
        backup = active ? words : nil
    }

    mutating func clear() {
        pending = nil
        backup = nil
    }
}

enum PassphraseConfirmation {
    case incomplete, mismatch, ready

    init(_ value: String, _ confirmation: String) {
        if value.isEmpty || confirmation.isEmpty {
            self = .incomplete
        } else {
            self = value.utf8.elementsEqual(confirmation.utf8) ? .ready : .mismatch
        }
    }

    // Monitor recovery sends both hex strings to the engine for decoding and comparison.
    static func recoveryVault(_ value: String, _ confirmation: String, format: String) -> Self {
        if format == "raw-hex" {
            return value.isEmpty || confirmation.isEmpty ? .incomplete : .ready
        }
        return Self(value, confirmation)
    }

    @ViewBuilder
    func feedback(_ message: LocalizedStringKey) -> some View {
        if self == .mismatch {
            Label(message, systemImage: "exclamationmark.circle.fill")
                .foregroundStyle(.red)
        }
    }
}

struct ReviewTimeline<Content: View>: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var lastDeadline: TimeInterval = 0
    let deadlines: [TimeInterval]
    @ViewBuilder let content: (TimeInterval) -> Content

    var body: some View {
        let now = max(lastDeadline, Date.now.timeIntervalSince1970)
        let next = scenePhase == .active ? deadlines.filter { $0 > now }.min() : nil
        content(now)
            .task(id: next) {
                guard let next else { return }
                let delay = max(0, next - Date.now.timeIntervalSince1970)
                do {
                    try await Task.sleep(for: .seconds(delay))
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                lastDeadline = next
            }
    }
}

struct VaultFormatControl: View {
    @Binding var format: String

    var body: some View {
        DisclosureGroup("Vault Passphrase Format") {
            Picker("Format", selection: $format) {
                Text("Single line").tag("single-line")
                Text("Raw bytes hex").tag("raw-hex")
            }
        }
    }
}

struct RecoveryWordsView: View {
    @Environment(\.scenePhase) private var scenePhase
    let backup: RecoveryBackup
    var done: (() -> Void)? = nil
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading) {
            Text("Recovery Words").font(.title2)
            if scenePhase == .active {
                ViewThatFits(in: .vertical) {
                    recoveryDetails
                    ScrollView { recoveryDetails }
                }
            }
            HStack {
                Spacer()
                Button("Done") {
                    if let done { done() } else { dismiss() }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .presentationSizing(.form.fitted(horizontal: false, vertical: true))
    }

    private var recoveryDetails: some View {
        VStack(alignment: .leading) {
            Text(backup.words).font(.body.monospaced())
                .privacySensitive()
                .textSelection(.disabled)
            LabeledContent("Network", value: backup.network.capitalized)
            LabeledContent("Account path", value: backup.path)
            Text(backup.seedPassphrase
                 ? "Record the words, network and path privately. Back up the exact seed passphrase you chose."
                 : "Record the words, network and path privately. Use an empty BIP39 seed passphrase.")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
    }
}
