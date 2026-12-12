import SwiftUI

enum AddAgentRoute { case local, paired }

struct LocalAgentEnrollment: Decodable {
    enum Stage: String, Decodable {
        case create, recover, delegate, register, registered, upgrade, conflict, unavailable
    }

    struct Update: Decodable {
        let previous: String
        let replacement: String
        let previousVersion: String
        let replacementVersion: String
    }

    enum Funding: Equatable {
        case checking
        case ready(String)
    }

    let stage: Stage
    let target: String?
    let network: String?
    let review: String?
    let consentRecorded: Bool?
    let update: Update?
    let detail: String?
    let publicMainnet: Bool?
    let fundingAddress: String?

    var funding: Funding? {
        guard stage == .registered, network == "mainnet", publicMainnet == true else { return nil }
        guard let fundingAddress, !fundingAddress.isEmpty else { return .checking }
        return .ready(fundingAddress)
    }
}

struct AddAgentSheet: View {
    let session: WalletSession
    let copyStatus: ActivationCopyStatus?
    let finish: () -> Void

    @State private var canChooseRoute: Bool
    @State private var route: AddAgentRoute
    @State private var presentation = UUID()

    init(session: WalletSession, copyStatus: ActivationCopyStatus?, finish: @escaping () -> Void) {
        self.session = session
        self.copyStatus = copyStatus
        self.finish = finish
        let initial = session.initialAddAgentRoute
        _canChooseRoute = State(initialValue: initial == .local)
        _route = State(initialValue: initial)
    }

    var body: some View {
        VStack(alignment: .leading) {
            if canChooseRoute {
                Picker("Agent connection", selection: $route) {
                    Text("Local Client").tag(AddAgentRoute.local)
                    Text("Paired Installation").tag(AddAgentRoute.paired)
                }
                .pickerStyle(.segmented)
                .disabled(session.isBusy)
                .padding([.top, .horizontal])

            }
            switch route {
            case .local: LocalAgentView(session: session, presentation: presentation, finish: finish)
            case .paired: AddAgentView(session: session, copyStatus: copyStatus, finish: finish)
            }
        }
        .onAppear { session.beginAddAgent(route, presentation: presentation) }
        .onChange(of: route) {
            presentation = UUID()
            session.beginAddAgent(route, presentation: presentation)
        }
        .onDisappear { session.endAddAgent(presentation) }
    }
}

private struct LocalAgentView: View {
    let session: WalletSession
    let presentation: UUID
    let finish: () -> Void

    @State private var network = "mainnet"
    @State private var review = "full-delegation"
    @State private var path = ""
    @State private var password = ""
    @State private var confirmation = ""
    @State private var seed = ""
    @State private var seedConfirmation = ""
    @State private var recovery = ""
    @State private var backup: RecoveryBackup?
    @State private var visible = false

    private var state: LocalAgentEnrollment? { session.localEnrollment(for: presentation) }

    var body: some View {
        VStack(alignment: .leading) {
            if let target = state?.target {
                LabeledContent("Local client", value: target)
            }
            if let detail = session.addAgentError(for: presentation) ?? state?.detail {
                Label(detail, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            }
            switch state?.stage {
            case .create: createForm
            case .recover: recoveryForm
            case .delegate: consentForm
            case .register: registration
            case .registered: completion
            case .upgrade:
                if let update = state?.update { upgradeForm(update) }
            case .unavailable, .conflict:
                Button("Check Again") { session.send("local_enrollment_status") }
            case nil:
                if session.isBusy {
                    ProgressView("Checking the local client…")
                } else {
                    Button("Check Local Client") { session.send("local_enrollment_status") }
                }
            }
            HStack {
                Spacer()
                Button(state?.stage == .registered ? "Done" : "Close") {
                    if state?.stage == .registered { session.retryMonitor() }
                    finish()
                }
            }
        }
        .padding()
        .onAppear {
            visible = true
        }
        .onDisappear {
            visible = false
            backup = nil
            clearSecrets()
        }
        .onChange(of: session.isOpen) {
            if !session.isOpen { backup = nil; clearSecrets() }
        }
        .sheet(item: $backup) { words in RecoveryWordsView(backup: words) }
    }

    private var createForm: some View {
        Form {
            Section("Dedicated Wallet") {
                Text("Create a fresh wallet for clients under this trusted Mac login.")
                sharingScope
                Picker("Network", selection: $network) {
                    Text("Mainnet").tag("mainnet")
                    Text("Chipnet").tag("chipnet")
                }
                if network == "mainnet" {
                    Text("Olivine checks a starting block with public BCH peers before creating the Mainnet wallet.")
                        .foregroundStyle(.secondary)
                }
                Picker("Wallet payment review", selection: $review) {
                    Text("Full delegation").tag("full-delegation")
                    Text("Require owner review").tag("owner")
                }
                Text("The wallet’s review policy is separate from the client’s conversation preferences.")
                    .foregroundStyle(.secondary)
            }
            Section("Owner Recovery Vault") {
                Text("Use a vault password of 16 to 1,024 UTF-8 bytes.")
                    .foregroundStyle(.secondary)
                passwordField
                SecureField("Confirm vault password", text: $confirmation).privacySensitive()
                LabeledContent("Recovery words", value: "24 words · BIP39")
                DisclosureGroup("Advanced Recovery Options") {
                    SecureField("BIP39 passphrase (optional)", text: $seed).privacySensitive()
                    SecureField("Confirm BIP39 passphrase", text: $seedConfirmation).privacySensitive()
                    TextField("Hardened account path (optional)", text: $path)
                }
            }
            Button("Create Wallet") {
                submit("local_enrollment_create", [
                    "network": network, "review": review, "path": path,
                    "vault": password, "confirmation": confirmation,
                    "seed": seed, "seed-confirmation": seedConfirmation,
                ])
            }
            .disabled(session.isBusy || password.isEmpty || confirmation.isEmpty)
            if network == "mainnet" && session.isBusy {
                ProgressView("Checking the Mainnet starting block…")
            }
        }
        .formStyle(.grouped)
    }

    private var recoveryForm: some View {
        Form {
            Section("Verify an Offline Copy") {
                Text("Write down all 24 recovery words, the network and the account path. Keep the exact BIP39 passphrase with those instructions if you chose one.")
                passwordField
                Button("Show Recovery Words…") {
                    session.showLocalEnrollmentWords(vault: password, presentation: presentation) { words in
                        if visible && state?.stage == .recover { backup = words }
                    }
                    clearSecrets()
                }
                .disabled(session.isBusy || password.isEmpty)
                SecureField("24 words from your offline copy", text: $recovery).privacySensitive()
                SecureField("BIP39 passphrase from your copy (if any)", text: $seed).privacySensitive()
                Button("Verify Recovery") {
                    submit("local_enrollment_verify", ["vault": password, "words": recovery, "seed": seed])
                }
                .disabled(session.isBusy || password.isEmpty || recovery.isEmpty)
            }
        }
        .formStyle(.grouped)
    }

    private var consentForm: some View {
        Form {
            Section("Spending Access") {
                Text("Every client with this registration under the trusted Mac login can use this account. Access covers the full eligible balance and future deposits.")
                sharingScope
                Text("Revoking the grant blocks this registration. Copies of the account key and equivalent access under the same login can survive revocation.")
                if state?.publicMainnet == true {
                    Text("Olivine will verify the wallet and monitor over public Mainnet peers before showing a receive address.")
                        .foregroundStyle(.secondary)
                }
                walletSettings
                passwordField
                Button(state?.consentRecorded == true ? "Resume Activation" : "Allow Spending and Register") {
                    var fields = ["vault": password]
                    if state?.consentRecorded != true { fields["consent"] = "yes" }
                    submit("local_enrollment_activate", fields)
                }
                .disabled(session.isBusy || password.isEmpty)
            }
        }
        .formStyle(.grouped)
    }

    private var registration: some View {
        VStack(alignment: .leading) {
            Text("The wallet is saved. Retry to finish setting up the same wallet and its monitor.")
            Button("Retry Registration") { session.send("local_enrollment_register") }
                .disabled(session.isBusy)
        }
    }

    private var completion: some View {
        VStack(alignment: .leading) {
            Label("Wallet registered", systemImage: "checkmark.circle")
            walletSettings
            Text("Find this account in the sidebar.")
            switch state?.funding {
            case .checking:
                ProgressView("Verifying Mainnet and the saved receive request…")
                Text("Wait for Ready to Receive before funding this wallet.")
                    .foregroundStyle(.secondary)
            case let .ready(address):
                Label("Ready to Receive", systemImage: "checkmark.circle")
                Text(address).textSelection(.enabled)
            case nil:
                Text("This wallet is offline and not ready to fund.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func upgradeForm(_ update: LocalAgentEnrollment.Update) -> some View {
        Form {
            Section("Approve Local Wallet Upgrade") {
                LabeledContent("Selected version", value: update.previousVersion)
                LabeledContent("Replacement version", value: update.replacementVersion)
                LabeledContent("Replacement SHA-256", value: update.replacement)
                Text("The wallet and registration stay the same. Reconnect open client sessions after upgrading.")
                passwordField
                Button("Approve Upgrade") {
                    submit("local_enrollment_upgrade", [
                        "vault": password, "previous": update.previous, "replacement": update.replacement,
                    ])
                }
                .disabled(session.isBusy || password.isEmpty)
            }
        }
        .formStyle(.grouped)
    }

    private var passwordField: some View {
        SecureField("Vault password", text: $password).privacySensitive()
    }

    private var sharingScope: some View {
        Text("Other chats and desktop, command-line, and editor clients can use the same registration under this login. Separate client profiles have their own settings and registrations.")
            .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private var walletSettings: some View {
        if let network = state?.network {
            LabeledContent("Network", value: network == "mainnet" ? "Mainnet" : "Chipnet")
        }
        if let review = state?.review {
            LabeledContent("Wallet payment review", value: review == "owner" ? "Owner review" : "Full delegation")
        }
    }

    private func submit(_ action: String, _ fields: [String: String]) {
        session.send(action, fields)
        clearSecrets()
    }

    private func clearSecrets() {
        password = ""
        confirmation = ""
        seed = ""
        seedConfirmation = ""
        recovery = ""
    }
}
