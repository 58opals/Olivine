import SwiftUI
import UniformTypeIdentifiers

struct MonitorDashboard: View {
    let monitor: MonitorOverview
    let proof: String?
    let send: (String, [String: String]) -> Void
    let dismissProof: () -> Void

    @State private var section = Pane.activity
    @State private var recoveryForm: RecoveryFormMode?
    @State private var choosingReceipt = false
    @State private var settingPeer = false

    private enum Pane: Hashable {
        case activity, account, recovery
    }

    var body: some View {
        TabView(selection: $section) {
            Tab("Activity", systemImage: "list.bullet", value: Pane.activity) { activity }
            Tab("Account", systemImage: "person.crop.circle", value: Pane.account) { account }
            Tab("Recovery", systemImage: "lock.shield", value: Pane.recovery) { recovery }
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 12)
        .onChange(of: section) {
            if section != .recovery { dismissProof() }
        }
        .sheet(item: $recoveryForm) { mode in
            MonitorRecoveryForm(mode: mode, monitor: monitor, send: send)
        }
        .sheet(isPresented: $settingPeer) {
            MonitorPeerForm(send: send)
        }
        .fileImporter(isPresented: $choosingReceipt, allowedContentTypes: [.data]) { result in
            if case let .success(url) = result {
                send("monitor_receipt_import", ["receipt": url.path])
            }
        }
    }

    private var activity: some View {
        Form {
            Section("Balance") {
                Label(monitor.activityStatusTitle, systemImage: monitor.status.symbol)
                if let height = monitor.height {
                    LabeledContent(monitor.balanceTitle, value: monitor.confirmed.map(satoshis) ?? "Unavailable")
                    LabeledContent("Balance as of block", value: height.formatted())
                    if let checked = monitor.lastChecked {
                        LabeledContent("Balance last checked", value: date(checked).formatted(date: .abbreviated, time: .standard))
                    }
                } else {
                    LabeledContent(monitor.balanceTitle, value: "Unavailable")
                }
                if let progress = monitor.chainProgress {
                    LabeledContent("Selected header height", value: progress.selectedTip.height.formatted())
                    LabeledContent("Last scanned block", value: progress.scannedTip?.height.formatted() ?? "Unavailable")
                }
                DisclosureGroup("Scan Coverage") {
                    if let start = monitor.coverageStart {
                        LabeledContent("Scan start block", value: start.formatted())
                    }
                    LabeledContent("Receive indices", value: indices(endingBefore: monitor.receiveEnd))
                    LabeledContent("Change indices", value: indices(endingBefore: monitor.changeEnd))
                    if let progress = monitor.chainProgress {
                        LabeledContent("Selected header ID") { selectable(progress.selectedTip.blockHash) }
                        if let scanned = progress.scannedTip {
                            LabeledContent("Last scanned block ID") { selectable(scanned.blockHash) }
                        }
                    }
                    if let hash = monitor.blockHash {
                        LabeledContent("Balance block ID") { selectable(hash) }
                    }
                }
                if !monitor.historyComplete {
                    Text(monitor.chainProgress == nil
                         ? "Current transaction coverage is unavailable."
                         : "Transaction history for the selected branch is incomplete.")
                        .foregroundStyle(.secondary)
                }
                if monitor.canSetPeer == true && monitor.status != .connected {
                    Button("Set BCH Peer…") { settingPeer = true }
                }
            }
            Section(monitor.height != nil && monitor.status != .connected ? "Last Verified Transactions" : "Recent Transactions") {
                if monitor.height == nil {
                    Text("Transactions unavailable until the first scan finishes.")
                        .foregroundStyle(.secondary)
                } else if monitor.transactions.isEmpty {
                    Text("No transactions in the last verified view.").foregroundStyle(.secondary)
                } else {
                    ForEach(monitor.transactions) { transaction in
                        transactionRow(transaction)
                    }
                }
                Button("Import Payment Receipt…") { choosingReceipt = true }
            }
        }
        .formStyle(.grouped)
    }

    private func transactionRow(_ transaction: WalletTransaction) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(transaction.outgoing > 0 ? "Outgoing transaction" : "Incoming transaction")
                .font(.headline)
            LabeledContent("Balance change", value: transaction.balanceChange())
            if transaction.outgoing > 0 {
                LabeledContent("Account inputs", value: satoshis(transaction.outgoing))
                LabeledContent("Account outputs", value: satoshis(transaction.incoming))
            }
            if let paid = transaction.paid {
                LabeledContent("Payment amount", value: satoshis(paid))
            }
            if let fee = transaction.fee {
                LabeledContent("Miner fee", value: satoshis(fee))
            }
            LabeledContent("Confirmed in block", value: transaction.height.formatted())
            if let confirmations = monitor.confirmations(for: transaction) {
                LabeledContent(
                    monitor.status == .connected ? "Confirmations" : "Confirmations at balance block",
                    value: confirmations.formatted()
                )
            }
            if let runner = transaction.attributedInstallation {
                LabeledContent("Paid by", value: runner)
            } else if transaction.outgoing > 0 {
                Text("No matching authenticated payment receipt.").foregroundStyle(.secondary)
            }
            selectable(transaction.id)
        }
    }

    private var account: some View {
        Form {
            Section("Installation") {
                LabeledContent("Name", value: monitor.runnerName)
                LabeledContent("Network", value: monitor.network.capitalized)
                LabeledContent("Public identity") { selectable(monitor.identity) }
                LabeledContent("BIP32 account path") { selectable(monitor.path) }
                LabeledContent("Verified original receive address") { selectable(monitor.receiveAddress) }
                if let receive = monitor.receivePreview, receive != monitor.receiveAddress {
                    LabeledContent("First receive address") { selectable(receive) }
                }
                if let change = monitor.changePreview {
                    LabeledContent("First change address") { selectable(change) }
                }
            }
            Section("Spending Permissions") {
                if let report = monitor.permissions {
                    LabeledContent("Source", value: report.source)
                    LabeledContent("Reported wallet policy", value: report.spending)
                    LabeledContent("Reported client grant", value: report.clientGrant?.capitalized ?? "Unavailable")
                    if let capabilities = report.capabilityNames, !capabilities.isEmpty {
                        LabeledContent("Reported capabilities", value: capabilities.joined(separator: ", "))
                    }
                    LabeledContent("Chat review preference", value: report.chatReviewLabel)
                    LabeledContent("Report age") {
                        Text(date(report.observedAt), style: .relative)
                    }
                    if report.stale {
                        Label("The last authenticated report is stale.", systemImage: "clock")
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Text("No authenticated permission report is available.").foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var recovery: some View {
        Form {
            Section("Owner Backup") {
                if monitor.recoveryConfigured {
                    Label("Recovery backup locked", systemImage: "lock")
                    Button("Unlock and Verify Backup…") { recoveryForm = .verify }
                    Button("Restore Restricted Wallet…") { recoveryForm = .restore }
                    if monitor.deliveredBackupAvailable == true {
                        Button("Export Owner Backup…") { recoveryForm = .export }
                    }
                } else {
                    Text("Verify the owner’s backup before funding this account.")
                    if monitor.deliveredBackupAvailable == true {
                        Button("Use Delivered Backup…") { recoveryForm = .delivered }
                    }
                    if monitor.recoveryHandoffAvailable == true {
                        Button("Use Saved Encrypted Backup…") { recoveryForm = .importBackup }
                    }
                    Button("Use Recovery Words…") { recoveryForm = .save }
                }
            }
            if let proof {
                Section("Recovery Proof") {
                    Label("The backup reproduced the original receive address.", systemImage: "checkmark.shield")
                    selectable(proof).privacySensitive()
                    Button("Hide Proof", action: dismissProof)
                }
            }
        }
        .formStyle(.grouped)
    }

    private func indices(endingBefore end: UInt32) -> String {
        guard end > 0 else { return "None" }
        return "0 to \((end - 1).formatted())"
    }
}

struct MonitorEnrollmentForm: View {
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var network = "mainnet"
    @State private var pairing = ""
    @State private var offer = ""
    @State private var expected = ""
    @State private var peer = ""

    var body: some View {
        Form {
            Section("Import Monitor Offer") {
                TextField("Monitor name", text: $name)
                Picker("Network", selection: $network) {
                    Text("Mainnet").tag("mainnet")
                    Text("Chipnet").tag("chipnet")
                }
            }
            Section("Private Handoff") {
                MonitorPathField("Owner pairing directory", path: $pairing, kind: .folder)
                MonitorPathField("Signed monitor offer", path: $offer)
                TextField("Original receive CashAddr", text: $expected)
            }
            Section("Chain Connection") {
                TextField("BCH peer IP:port (optional)", text: $peer, prompt: Text("Leave blank to work offline"))
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button("Pair Monitor", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.isEmpty || pairing.isEmpty || offer.isEmpty || expected.isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 580, height: 470)
    }

    private func submit() {
        send("monitor_enroll", [
            "name": name, "network": network, "pairing": pairing, "offer": offer,
            "expected": expected, "peer": peer
        ])
        dismiss()
    }
}

private struct MonitorPeerForm: View {
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var peer = ""

    var body: some View {
        Form {
            Section("Set BCH Peer") {
                TextField("BCH peer IP:port", text: $peer)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button("Connect") {
                    send("monitor_connect", ["peer": peer])
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(peer.isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
    }
}

private enum RecoveryFormMode: String, Identifiable {
    case save, verify, restore, delivered, export
    case importBackup = "import"

    var id: Self { self }
    var title: String {
        switch self {
        case .save: "Save and Verify Backup"
        case .verify: "Unlock and Verify Backup"
        case .restore: "Restore Restricted Wallet"
        case .importBackup: "Import and Verify Backup"
        case .delivered: "Verify Delivered Backup"
        case .export: "Export Owner Backup"
        }
    }

    var height: CGFloat {
        switch self {
        case .save: 600
        case .verify: 300
        case .restore: 490
        case .importBackup: 470
        case .delivered: 330
        case .export: 420
        }
    }

    var createsVault: Bool {
        self == .save || self == .importBackup || self == .delivered
    }
}

private struct MonitorRecoveryForm: View {
    let mode: RecoveryFormMode
    let monitor: MonitorOverview
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var vault = ""
    @State private var confirmation = ""
    @State private var vaultFormat = "single-line"
    @State private var words = ""
    @State private var seed = ""
    @State private var seedFormat = "single-line"
    @State private var pairing = ""
    @State private var invitation = ""
    @State private var signedRequest = ""
    @State private var walletName = ""
    @State private var newVault = ""
    @State private var newVaultConfirmation = ""
    @State private var newVaultFormat = "single-line"
    @State private var backupFile = ""
    @State private var recoveryCode = ""
    @State private var recoveryCodeFormat = "single-line"
    @State private var backupDirectory = ""
    @State private var recoveryCodeDirectory = ""

    var body: some View {
        Form {
            if mode == .importBackup {
                Section("Saved Encrypted Backup") {
                    MonitorPathField("Saved backup file", path: $backupFile)
                    Text("Choose backup.oliv from your saved backup folder.")
                        .foregroundStyle(.secondary)
                    SecureField("Recovery code", text: $recoveryCode).privacySensitive()
                    DisclosureGroup("Recovery Code Format") {
                        Picker("Format", selection: $recoveryCodeFormat) {
                            Text("Single line").tag("single-line")
                            Text("Raw bytes hex").tag("raw-hex")
                        }
                    }
                }
            }
            if mode == .export {
                Section("Independent Storage") {
                    MonitorPathField("Backup folder", path: $backupDirectory, kind: .folder)
                    MonitorPathField("Separate recovery code folder", path: $recoveryCodeDirectory, kind: .folder)
                }
            }
            Section(mode.createsVault ? "Local Recovery Vault" : mode.title) {
                LabeledContent("Network", value: monitor.network.capitalized)
                LabeledContent("BIP32 account path", value: monitor.path)
                SecureField(
                    mode.createsVault ? "New recovery vault passphrase" : "Recovery vault passphrase",
                    text: $vault
                )
                .privacySensitive()
                if mode.createsVault {
                    SecureField("Confirm recovery vault passphrase", text: $confirmation).privacySensitive()
                }
                VaultFormatControl(format: $vaultFormat)
            }
            if mode == .restore {
                Section("New Wallet") {
                    TextField("Wallet name", text: $walletName)
                    SecureField("New wallet vault passphrase", text: $newVault).privacySensitive()
                    SecureField("Confirm new wallet vault passphrase", text: $newVaultConfirmation).privacySensitive()
                    VaultFormatControl(format: $newVaultFormat)
                    Text("The restored wallet starts locked and restricted, with no installation grants.")
                        .foregroundStyle(.secondary)
                }
            } else if mode == .save {
                Section("Backup") {
                    SecureField("English recovery words", text: $words).privacySensitive()
                    SecureField("BIP39 seed passphrase (optional)", text: $seed).privacySensitive()
                    Picker("Seed passphrase format", selection: $seedFormat) {
                        Text("Single line").tag("single-line")
                        Text("Exact UTF-8 hex").tag("utf8-hex")
                    }
                }
                if monitor.recoveryHandoffAvailable != true {
                    Section("Private Handoff") {
                        MonitorPathField("Owner pairing directory", path: $pairing, kind: .folder)
                        TextField("Recovery invitation hex", text: $invitation)
                        TextField("Signed recovery request hex", text: $signedRequest)
                    }
                }
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button(mode.title, action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
            }
        }
        .formStyle(.grouped)
        .frame(width: 580, height: mode.height)
    }

    private var canSubmit: Bool {
        guard !vault.isEmpty else { return false }
        switch mode {
        case .verify:
            return true
        case .restore:
            return !walletName.isEmpty && !newVault.isEmpty && !newVaultConfirmation.isEmpty
        case .importBackup:
            return !backupFile.isEmpty && !recoveryCode.isEmpty && !confirmation.isEmpty
        case .delivered:
            return !confirmation.isEmpty
        case .export:
            return !backupDirectory.isEmpty && !recoveryCodeDirectory.isEmpty
        case .save:
            guard !confirmation.isEmpty, !words.isEmpty else { return false }
            return monitor.recoveryHandoffAvailable == true
                || (!pairing.isEmpty && !invitation.isEmpty && !signedRequest.isEmpty)
        }
    }

    private func submit() {
        var fields = ["vault": vault, "vault-format": vaultFormat]
        switch mode {
        case .importBackup:
            fields["backup-file"] = backupFile
            fields["recovery-code"] = recoveryCode
            fields["recovery-code-format"] = recoveryCodeFormat
            fields["vault-confirm"] = confirmation
        case .delivered:
            fields["vault-confirm"] = confirmation
        case .export:
            fields["backup-directory"] = backupDirectory
            fields["recovery-code-directory"] = recoveryCodeDirectory
        case .save:
            fields["vault-confirm"] = confirmation
            fields["words"] = words
            fields["seed-passphrase"] = seed
            fields["seed-format"] = seedFormat
            if monitor.recoveryHandoffAvailable != true {
                fields["pairing"] = pairing
                fields["invitation"] = invitation
                fields["signed-request"] = signedRequest
            }
        case .restore:
            fields["name"] = walletName
            fields["new-vault"] = newVault
            fields["new-vault-confirm"] = newVaultConfirmation
            fields["new-vault-format"] = newVaultFormat
        case .verify:
            break
        }
        send("monitor_recovery_\(mode.rawValue)", fields)
        vault = ""
        confirmation = ""
        words = ""
        seed = ""
        newVault = ""
        newVaultConfirmation = ""
        recoveryCode = ""
        dismiss()
    }
}

private struct MonitorPathField: View {
    let title: String
    @Binding var path: String
    let kind: UTType

    @State private var choosing = false

    init(_ title: String, path: Binding<String>, kind: UTType = .data) {
        self.title = title
        self._path = path
        self.kind = kind
    }

    var body: some View {
        HStack {
            TextField(title, text: $path)
            Button("Choose…") { choosing = true }
                .accessibilityLabel("Choose \(title)")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [kind]) { result in
            if case let .success(url) = result { path = url.path }
        }
    }
}

private func date(_ seconds: UInt64) -> Date {
    Date(timeIntervalSince1970: TimeInterval(seconds))
}

private func satoshis(_ amount: UInt64) -> String {
    "\(amount.formatted()) sat"
}

private func selectable(_ text: String) -> some View {
    Text(text)
        .font(.system(.caption, design: .monospaced))
        .textSelection(.enabled)
}
