import AppKit
import SwiftUI

enum ActivationCopyStatus: Equatable {
    case copied, failed

    init(written: Bool) {
        self = written ? .copied : .failed
    }
}

@MainActor
func copyActivationMessage(_ record: String) -> ActivationCopyStatus {
    let pasteboard = NSPasteboard.general
    pasteboard.prepareForNewContents(with: .currentHostOnly)
    return ActivationCopyStatus(written: pasteboard.setString(record, forType: .string))
}

struct AddAgentView: View {
    @Bindable var session: WalletSession
    let copyStatus: ActivationCopyStatus?
    let finish: () -> Void

    @State private var name = ""
    @State private var platform = ""
    @State private var customPath = ""
    @State private var vault = ""
    @State private var confirmVault = ""
    @State private var seedEnabled = false
    @State private var seed = ""
    @State private var confirmSeed = ""
    @State private var word4 = ""
    @State private var word11 = ""
    @State private var word19 = ""
    @State private var review = false
    @State private var triedPair = false
    @State private var copied = false
    @Environment(\.scenePhase) private var scenePhase
    @State private var reveal = RecoveryReveal()
    @State private var visible = false

    private let welcome = "Install Olivine and get ready for using BCH."
    private var stage: AgentEnrollment.Stage? { session.enrollment?.stage }
    private var protectedDelivery: Bool {
        session.enrollment?.protectedDelivery == true || (stage == nil && session.protectedEnrollment != nil)
    }

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                Spacer()
                Text("Step \(step) of 4").font(.callout)
            }
            .foregroundStyle(.secondary)
            .padding([.horizontal, .top])

            heading
            if let error = session.error {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
            }
            if session.enrollment?.needsRenewal == true {
                GroupBox {
                    enrollmentExplanation("Renew the Pairing Request",
                        detail: "Ask the same installation for a fresh request. You’ll verify the same backup again.")
                    if protectedDelivery {
                        Button("Check for New Request") { session.send("monitor_enrollment_start") }
                            .disabled(session.isBusy)
                    } else {
                        PasteButton(payloadType: String.self) { records in
                            guard records.count == 1, let record = records.first else { return }
                            session.send("monitor_enrollment_pair", ["record": record])
                        }
                        .accessibilityLabel("Paste Renewed Pairing Request")
                        .disabled(session.isBusy)
                    }
                }
                .padding(.horizontal)
            }

            switch stage {
            case nil:
                if protectedDelivery { protectedPair } else { pair }
            case .wallet: wallet
            case .recovery: recovery
            case .access: spending
            case .reply, .checkingChain:
                if protectedDelivery { protectedReply } else { reply }
            case .ready: Spacer(minLength: 0)
            }
            footer
        }
        .padding(.horizontal)
        .sheet(item: $reveal.backup) { backup in RecoveryWordsView(backup: backup) }
        .onChange(of: scenePhase) {
            if scenePhase != .active { reveal.clear() }
        }
        .onAppear {
            visible = true
            if name.isEmpty { name = session.enrollment?.name ?? "" }
        }
        .onDisappear {
            visible = false
            reveal.clear()
            clearSecrets()
        }
        .onChange(of: session.isOpen) {
            if !session.isOpen {
                reveal.clear()
                clearSecrets()
            }
        }
        .onChange(of: stage) {
            reveal.clear()
            clearSecrets()
            if name.isEmpty { name = session.enrollment?.name ?? "" }
        }
    }

    private var heading: some View {
        let badge = session.enrollment?.monitorId.map(MonitorBadge.init(accountID:))
        return MonitorHeader(title, systemImage: badge?.symbol ?? "plus.circle", tint: .accentColor) {
            if let state = session.enrollment {
                HStack(alignment: .firstTextBaseline) {
                    Text(verbatim: name.isEmpty ? state.name : name)
                    if let label = platform.isEmpty ? state.platform : platform {
                        PlatformMarker(platform: label)
                    }
                    if stage == .wallet {
                        Label("Pairing verified", systemImage: "checkmark.seal")
                    } else if stage == .access {
                        Label("Recovery verified on this Mac", systemImage: "checkmark.shield")
                    }
                }
            } else {
                Text("Set up a separate BCH wallet for your agent on this Mac.")
            }
        } accessory: {
            if let state = session.enrollment {
                Label(networkTitle(state.network), systemImage: "network").foregroundStyle(.secondary)
            }
        }
    }

    private var title: String {
        switch stage {
        case nil: triedPair && session.error != nil ? "Can’t Pair This Installation" : "Add Agent"
        case .wallet: "Create Wallet"
        case .recovery: "Back Up Wallet"
        case .access:
            if let name = session.enrollment?.name { "Activate \(name)" } else { "Allow Spending" }
        case .reply, .checkingChain: "Finish Activation"
        case .ready: completionTitle
        }
    }

    private var completionTitle: String {
        session.showsEnrollmentReadiness ? "Ready to Receive" : "Enrollment Complete"
    }

    private var step: Int {
        switch stage {
        case nil: 1
        case .wallet: 2
        case .recovery: 3
        default: 4
        }
    }

    private var pair: some View {
        ScrollView {
            VStack(alignment: .leading) {
                VStack(alignment: .leading) {
                    enrollmentExplanation("Start in Chat", detail: "Send this message in your agent’s private chat.")
                    GroupBox {
                        HStack {
                            Text(welcome).font(.body.weight(.medium))
                            Spacer()
                            Button(copied ? "Copied" : "Copy", systemImage: "document.on.document") {
                                NSPasteboard.general.clearContents()
                                copied = NSPasteboard.general.setString(welcome, forType: .string)
                            }
                            .buttonStyle(.link)
                        }
                        .padding()
                    }
                    .padding(.top)
                }
                .padding()
                VStack(alignment: .leading) {
                    enrollmentExplanation("Pair This Mac",
                        detail: "Copy the pairing request from the verified installation’s reply, then paste it here.")
                    Label("Already installed? Ask your agent for a new pairing request.", systemImage: "bubble.left.and.bubble.right")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.top)
                }
                .padding()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var wallet: some View {
        Form {
            Section {
                TextField("Display name", text: $name)
                TextField("Platform label (optional)", text: $platform)
            } header: {
                MonitorSectionTitle("Sidebar")
            }
            Section {
                LabeledContent("Recovery words", value: "24 words · BIP39")
                DisclosureGroup("Advanced Options") {
                    Toggle("Use a seed passphrase", isOn: $seedEnabled).toggleStyle(.switch)
                    if seedEnabled {
                        SecureField("BIP39 seed passphrase", text: $seed).privacySensitive()
                        SecureField("Confirm seed passphrase", text: $confirmSeed).privacySensitive()
                        seedCheck.feedback("Seed passphrases don’t match.")
                        Text("Keep the seed passphrase with your recovery instructions. It is separate from the vault passphrase.")
                            .foregroundStyle(.secondary)
                    }
                    TextField("Derivation path", text: $customPath, prompt: Text(session.enrollment?.defaultPath ?? ""))
                        .monospacedDigit()
                }
            } header: {
                MonitorSectionTitle("Wallet Settings")
            }
            Section {
                vaultField
                vaultConfirmation
            } header: {
                MonitorSectionTitle("Local Recovery Vault")
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private var protectedPair: some View {
        Form {
            if let unavailable = session.protectedEnrollment?.unavailable {
                Label(unavailable, systemImage: "lock")
            } else if session.protectedEnrollment?.identityCreated == true {
                Text("Waiting for the protected installation to return its verified pairing request.")
                    .foregroundStyle(.secondary)
            } else {
                Section("Local Recovery Vault") {
                    if let network = session.protectedEnrollment?.network {
                        LabeledContent("Network", value: networkTitle(network))
                    }
                    vaultField
                    vaultConfirmation
                }
            }
        }
        .formStyle(.grouped)
    }

    private var recovery: some View {
        ScrollView {
            VStack(alignment: .leading) {
                VStack(alignment: .leading) {
                    enrollmentExplanation("Keep an Offline Copy",
                        detail: "Write down all 24 words in order and store them away from this Mac.")
                    GroupBox {
                        HStack {
                            Label("Recovery words", systemImage: "key")
                            Spacer()
                            Button("Show Words…") {
                                guard scenePhase == .active, visible, session.isOpen, stage == .recovery else { return }
                                let request = reveal.begin()
                                session.showEnrollmentWords(vault: vault) { reply in
                                    let active = visible && session.isOpen && stage == .recovery && scenePhase == .active
                                    reveal.finish(reply, for: request, active: active)
                                }
                                vault = ""
                            }
                            .disabled(session.isBusy || vault.isEmpty)
                        }
                        .padding()
                    }
                    .padding(.top)
                    vaultField.padding(.top)
                }
                .padding()
                VStack(alignment: .leading) {
                    enrollmentExplanation("Check Your Copy", detail: "Enter the requested words from your offline copy.")
                    HStack {
                        wordField("Word 4", $word4)
                        wordField("Word 11", $word11)
                        wordField("Word 19", $word19)
                    }
                    .padding(.top)
                    Text("Olivine will reopen the encrypted backup and verify that it restores this account.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.top)
                }
                .padding()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var spending: some View {
        Form {
            Section {
                LabeledContent("Wallet", value: session.enrollment?.name ?? "")
                if let access = session.enrollment?.sharedAccess {
                    LabeledContent("Installation", value: access.installation)
                    Text(access.installationId).font(.caption.monospaced()).textSelection(.enabled)
                    LabeledContent("Wallet client", value: access.client)
                    Text("All current and future callers authenticated by this installation share wallet access. The shared grant lets them receive BCH and request payments using all eligible funds, including future deposits.")
                    if let expiry = access.expiresAt {
                        LabeledContent("Grant expires", value: Date(timeIntervalSince1970: Double(expiry)).formatted())
                    } else {
                        Text("The grant stays active until revoked.")
                    }
                } else {
                    Text("This installation can spend all eligible BCH in this account, including future deposits, while the Mac is offline.")
                }
                if session.enrollment?.canReview == true {
                    Toggle("Review payments in chat", isOn: $review).toggleStyle(.switch)
                    if session.enrollment?.sharedAccess != nil {
                        Text("Review requires your approval of each exact payment in the conversation that requested it.")
                            .font(.callout)
                    }
                }
            } header: {
                MonitorSectionTitle("Spending Access")
            }
            Section {
                if !protectedDelivery {
                    Label("Send this encrypted message only in the original private chat.",
                        systemImage: "envelope.badge.shield.half.filled")
                }
                vaultField
            } header: {
                MonitorSectionTitle("Activation Message")
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private var protectedReply: some View {
        Form {
            if let blocker = session.enrollment?.completionBlocker {
                Label(blocker, systemImage: "clock")
            } else if stage == .checkingChain {
                Label("Verifying the same BCH block on this Mac.", systemImage: "clock")
            } else {
                Text("Olivine sends the approved activation through the protected installation.")
            }
            if stage == .reply || session.enrollment?.completionBlocker != nil {
                vaultField
            }
        }
        .formStyle(.grouped)
    }

    private var reply: some View {
        ScrollView {
            VStack(alignment: .leading) {
                VStack(alignment: .leading) {
                    enrollmentExplanation("Send the Activation Message",
                        detail: "Paste the encrypted message into the original private chat and send it.")
                    GroupBox {
                        HStack {
                            switch copyStatus {
                            case .copied:
                                Label("Encrypted message copied", systemImage: "checkmark.circle")
                            case .failed:
                                Label("Copy failed. The same encrypted message is saved.", systemImage: "exclamationmark.triangle")
                            case nil:
                                Label("Encrypted activation message", systemImage: "envelope.badge.shield.half.filled")
                            }
                            Spacer()
                            Button("Copy Again", systemImage: "document.on.document") { session.send("monitor_enrollment_copy") }
                                .buttonStyle(.link)
                                .disabled(session.isBusy)
                        }
                        .padding()
                    }
                    .padding(.top)
                    Text("Spending access may already be active while the reply is missing.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.top)
                }
                .padding()
                VStack(alignment: .leading) {
                    enrollmentExplanation("Check the Signed Reply",
                        detail: "Copy the signed reply from the same chat. Olivine will check that it matches this wallet.")
                    if let blocker = session.enrollment?.completionBlocker {
                        Label(blocker, systemImage: "clock")
                            .foregroundStyle(.secondary)
                            .padding(.top)
                    } else if stage == .checkingChain {
                        Label("Waiting for this Mac to verify the same BCH block.", systemImage: "clock")
                            .foregroundStyle(.secondary)
                            .padding(.top)
                    }
                }
                .padding()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var footer: some View {
        VStack(alignment: .leading) {
            Label(footerNote, systemImage: stage == .access ? "info.circle" : "lock")
                .font(.callout)
                .foregroundStyle(.secondary)
                .padding(.horizontal)
            Divider()
            HStack {
                if session.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                if stage == .ready {
                    Button("Done", action: leave)
                } else {
                    Button(stage == nil ? "Cancel" : "Finish Later", role: .cancel, action: leave)
                }
                footerAction
            }
            .controlSize(.large)
            .padding([.horizontal, .bottom])
        }
    }

    private var footerNote: String {
        switch stage {
        case nil: "Pairing verifies the installation. Spending requires your approval."
        case .wallet: "Your vault passphrase protects the backup on this Mac."
        case .recovery: "Keep the recovery words offline and out of chat."
        case .access: "A delivered key can still spend after you remove the monitor or revoke a local grant."
        case .reply, .checkingChain:
            "Keep this wallet unfunded until Olivine verifies the original request, recovery, payment route and fresh session."
        case .ready:
            protectedDelivery
                ? "Verify the current funding address with the protected installation before depositing BCH."
                : "Ask the installation to verify the current funding address in the original private chat before depositing BCH."
        }
    }

    @ViewBuilder
    private var footerAction: some View {
        switch stage {
        case nil:
            if let protectedEnrollment = session.protectedEnrollment {
                if protectedEnrollment.identityCreated || protectedEnrollment.unavailable != nil {
                    Button("Check for Pairing") { session.send("monitor_enrollment_start") }
                        .disabled(session.isBusy)
                } else {
                    Button("Create Local Vault") {
                        guard vaultCheck == .ready else { return }
                        session.send("monitor_enrollment_identity", ["vault": vault, "confirm-vault": confirmVault])
                        clearSecrets()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(session.isBusy || vaultCheck != .ready)
                }
            } else {
                PasteButton(payloadType: String.self) { records in
                    guard records.count == 1, let record = records.first else { return }
                    triedPair = true
                    session.send("monitor_enrollment_pair", ["record": record])
                }
                .accessibilityLabel("Paste Pairing Request")
                .help("Paste Pairing Request")
                .disabled(session.isBusy)
            }
        case .wallet:
            Button("Create Wallet") {
                guard canCreate else { return }
                session.send("monitor_enrollment_create", [
                    "name": name, "platform": platform, "vault": vault, "confirm-vault": confirmVault,
                    "seed-passphrase": seedEnabled ? seed : "",
                    "confirm-seed-passphrase": seedEnabled ? confirmSeed : "", "path": customPath,
                ])
                clearSecrets()
            }
            .buttonStyle(.borderedProminent)
            .disabled(session.isBusy || !canCreate)
        case .recovery:
            Button("Verify Backup") {
                session.send("monitor_enrollment_verify", [
                    "vault": vault, "word4": word4, "word11": word11, "word19": word19
                ])
                clearSecrets()
            }
            .buttonStyle(.borderedProminent)
            .disabled(session.isBusy || vault.isEmpty || word4.isEmpty || word11.isEmpty || word19.isEmpty)
        case .access:
            Button(protectedDelivery ? "Allow Spending" : "Allow Spending & Copy Message") {
                var fields = ["vault": vault, "review": review ? "yes" : "no"]
                fields["shared-scope"] = session.enrollment?.sharedAccess?.scope
                session.send("monitor_enrollment_allow", fields)
                vault = ""
            }
            .buttonStyle(.borderedProminent)
            .disabled(session.isBusy || vault.isEmpty)
        case .reply, .checkingChain:
            if protectedDelivery {
                if stage == .reply || session.enrollment?.completionBlocker != nil {
                    Button("Verify Activation") {
                        session.send("monitor_enrollment_finish", ["vault": vault])
                        vault = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(session.isBusy || vault.isEmpty)
                }
            } else {
                PasteButton(payloadType: String.self) { records in
                    guard records.count == 1, let record = records.first else { return }
                    session.send("monitor_enrollment_reply", ["record": record])
                }
                .accessibilityLabel("Paste Signed Reply")
                .help("Paste Signed Reply")
                .disabled(session.isBusy)
            }
        case .ready:
            EmptyView()
        }
    }

    private func enrollmentExplanation(_ title: String, detail: String) -> some View {
        VStack(alignment: .leading) {
            MonitorSectionTitle(title)
            Text(detail).foregroundStyle(.secondary)
        }
    }

    private var vaultCheck: PassphraseConfirmation { PassphraseConfirmation(vault, confirmVault) }
    private var seedCheck: PassphraseConfirmation { PassphraseConfirmation(seed, confirmSeed) }
    private var canCreate: Bool {
        !name.isEmpty && vaultCheck == .ready && (!seedEnabled || seedCheck == .ready)
    }

    @ViewBuilder
    private var vaultConfirmation: some View {
        SecureField("Confirm vault passphrase", text: $confirmVault).privacySensitive()
        vaultCheck.feedback("Vault passphrases don’t match.")
    }

    private var vaultField: some View {
        SecureField("Vault passphrase", text: $vault).privacySensitive()
    }

    private func wordField(_ title: String, _ value: Binding<String>) -> some View {
        VStack(alignment: .leading) {
            Text(title).font(.callout).foregroundStyle(.secondary)
            SecureField(title, text: value)
                .labelsHidden()
                .textFieldStyle(.roundedBorder)
                .privacySensitive()
        }
    }

    private func leave() {
        clearSecrets()
        finish()
    }

    private func clearSecrets() {
        vault = ""
        confirmVault = ""
        seed = ""
        confirmSeed = ""
        word4 = ""
        word11 = ""
        word19 = ""
    }
}
