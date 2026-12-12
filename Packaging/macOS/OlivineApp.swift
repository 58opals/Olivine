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
            .onDisappear { monitor.stop() }
        }
        .restorationBehavior(.disabled)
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
    let backup: RecoveryBackup
    var done: (() -> Void)? = nil
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading) {
            Text("Recovery Words").font(.title2)
            ViewThatFits(in: .vertical) {
                recoveryDetails
                ScrollView { recoveryDetails }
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
