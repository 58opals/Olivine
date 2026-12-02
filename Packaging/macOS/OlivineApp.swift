import SwiftUI

@main
struct OlivineApp: App {
    @State private var wallet = WalletSession()

    var body: some Scene {
        Window("Olivine", id: "wallet") {
            WalletWindow(session: wallet)
                .frame(minWidth: 560, minHeight: 440)
                .task { wallet.start() }
                .onDisappear { wallet.stop() }
        }
        .defaultSize(width: 740, height: 660)
        .restorationBehavior(.disabled)
    }
}

struct WalletWindow: View {
    @Bindable var session: WalletSession
    @State private var selectedName = ""
    @State private var selectedMonitor = ""
    @State private var vault = ""
    @State private var vaultFormat = "single-line"
    @State private var account: AccountMode?
    @State private var protectedAction: ProtectedAction?
    @State private var enrollingMonitor = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let error = session.error {
                Label(error, systemImage: "exclamationmark.triangle")
                    .padding(.horizontal, 22)
                    .padding(.top, 12)
                    .foregroundStyle(.red)
                    .accessibilityAddTraits(.updatesFrequently)
            }
            ForEach(session.notices.enumerated(), id: \.offset) { _, notice in
                Text(notice).padding(.horizontal, 22)
            }
            if let monitor = session.monitor {
                MonitorDashboard(
                    monitor: monitor,
                    proof: session.recoveryProof,
                    send: session.send,
                    dismissProof: { session.recoveryProof = nil }
                )
                .id(monitor.name)
                .disabled(session.isBusy)
            } else if let wallet = session.wallet {
                WalletDashboard(
                    wallet: wallet,
                    payment: session.payment,
                    send: session.send,
                    protectedAction: { protectedAction = $0 }
                )
                .id(wallet.name)
                .disabled(session.isBusy)
            } else if session.isOpen {
                chooser
            } else if session.error != nil {
                ContentUnavailableView {
                    Label("Wallet unavailable", systemImage: "lock")
                } actions: {
                    Button("Open Wallet", action: session.start)
                }
            } else {
                ProgressView("Opening Olivine…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(session.monitor?.name ?? session.wallet?.name ?? "Olivine")
        .toolbar {
            if session.selection != nil {
                Button("Refresh", systemImage: "arrow.clockwise") { session.send("snapshot") }
                    .disabled(session.isBusy)
            }
            if session.monitor != nil {
                Button("Close Monitor", systemImage: "xmark") { session.send("monitor_close") }
                    .disabled(session.isBusy)
            } else if session.wallet != nil {
                Button("Lock Wallet", systemImage: "lock") { session.send("lock") }
                    .disabled(session.isBusy)
            }
        }
        .onChange(of: session.names, initial: true) {
            if !session.names.contains(selectedName) {
                selectedName = session.names.first ?? ""
            }
        }
        .onChange(of: session.monitors, initial: true) {
            if !session.monitors.contains(selectedMonitor) {
                selectedMonitor = session.monitors.first ?? ""
            }
        }
        .task(id: session.isOpen) {
            await session.followSession()
        }
        .sheet(isPresented: $enrollingMonitor) {
            MonitorEnrollmentForm(send: session.send)
        }
        .sheet(item: $account) { mode in
            AccountForm(mode: mode, send: session.send)
        }
        .sheet(item: $protectedAction) { action in
            ProtectedForm(action: action, send: session.send)
        }
        .sheet(item: $session.backup) { backup in
            RecoveryWordsView(backup: backup)
        }
    }

    private var chooser: some View {
        Form {
            if let confirmation = session.pairingConfirmation {
                Section("Pairing Request") {
                    pairingDetail("Runner public signing key", value: confirmation.runnerKey)
                    pairingDetail("Mac public signing key", value: confirmation.macKey)
                    pairingDetail("Request reference", value: confirmation.request)
                    Button("Pair This Mac") {
                        session.send("monitor_confirm_pairing", ["id": confirmation.id])
                    }
                }
            }
            if let pairedMonitor = session.pairedMonitor {
                Section("Paired Installation") {
                    LabeledContent("Installation", value: pairedMonitor)
                    Button("Add Monitor") { session.send("monitor_accept_paired") }
                }
            } else if let pairingStatus = session.pairingStatus {
                Section("Paired Installation") {
                    Text(verbatim: pairingStatus)
                }
            }
            if !session.monitors.isEmpty {
                Section("Open a Monitor") {
                    Picker("Monitor", selection: $selectedMonitor) {
                        ForEach(session.monitors, id: \.self) { Text($0).tag($0) }
                    }
                    Button("Open Activity") {
                        session.send("monitor_open", ["name": selectedMonitor])
                    }
                    .disabled(selectedMonitor.isEmpty)
                }
            }
            if !session.names.isEmpty {
                Section("Open a Wallet") {
                    Picker("Wallet", selection: $selectedName) {
                        ForEach(session.names, id: \.self) { Text($0).tag($0) }
                    }
                    SecureField("Vault passphrase", text: $vault)
                    VaultFormatControl(format: $vaultFormat)
                    Button("Unlock") {
                        session.send("open", ["name": selectedName, "vault": vault, "vault-format": vaultFormat])
                        vault = ""
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(vault.isEmpty)
                }
            }
            Section("Wallet Setup") {
                Button("Import Monitor Offer…") { enrollingMonitor = true }
                Button("Create a Wallet…") { account = .create }
                Button("Restore a Wallet…") { account = .restore }
                Button("Pair a Runner Wallet…") { account = .pair }
            }
        }
        .formStyle(.grouped)
        .disabled(session.isBusy)
    }

    private func pairingDetail(_ label: LocalizedStringKey, value: String) -> some View {
        LabeledContent(label) {
            Text(verbatim: value)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(nil)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct WalletDashboard: View {
    let wallet: WalletOverview
    let payment: WalletPayment?
    let send: (String, [String: String]) -> Void
    let protectedAction: (ProtectedAction) -> Void

    @State private var recipient = ""
    @State private var amount = ""
    @State private var maxFee = ""

    var body: some View {
        Form {
            Section("Balance") {
                LabeledContent("Wallet", value: wallet.name)
                LabeledContent("Network", value: wallet.network.capitalized)
                if wallet.isOffline {
                    Label("Offline", systemImage: "wifi.slash")
                }
                if let height = wallet.height {
                    LabeledContent(wallet.lastVerified ? "Last verified block" : "Scanned block", value: String(height))
                }
                LabeledContent("Confirmed", value: wallet.confirmed.map(satoshis) ?? "Unavailable")
                LabeledContent("Available to spend", value: wallet.spendable.map(satoshis) ?? "Unavailable")
                if let blocker = wallet.blocker, wallet.spendable == nil {
                    Text(blocker).foregroundStyle(.secondary)
                }
                if wallet.canConnectPublic {
                    Button("Connect to Public BCH Mainnet…") { protectedAction(.connect) }
                }
            }
            if wallet.restricted {
                Section {
                    Label("Restricted recovery wallet. Ordinary receiving and spending are unavailable.", systemImage: "lock.shield")
                }
            } else {
                Section("Receive") {
                    if let address = wallet.receiveAddress {
                        Text(address).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        Button("Start Another Receive Request") { send("new-address", [:]) }
                    } else {
                        Button("Get a Receive Address") { send("receive", [:]) }
                    }
                }
                paymentSection
            }
            Section("Recent Transactions") {
                if !wallet.historyComplete {
                    Text("Transaction history is incomplete.").foregroundStyle(.secondary)
                }
                if wallet.transactions.isEmpty {
                    Text("No transactions to show.").foregroundStyle(.secondary)
                }
                ForEach(wallet.transactions) { transaction in
                    VStack(alignment: .leading, spacing: 4) {
                        LabeledContent("Balance change", value: transaction.balanceChange())
                        LabeledContent("Confirmed in block", value: String(transaction.height))
                        if let fee = transaction.fee {
                            LabeledContent("Miner fee", value: satoshis(fee))
                        }
                        Text(transaction.id)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            Section("Recovery") {
                Button("Show Recovery Words…") { protectedAction(.backup) }
            }
        }
        .formStyle(.grouped)
    }

    private var paymentSection: some View {
        Section("Send") {
            if let payment {
                ForEach((payment.notices ?? []).enumerated(), id: \.offset) { _, notice in
                    Text(notice).foregroundStyle(.secondary)
                }
                if payment.canPrepare {
                    TextField("Recipient CashAddr", text: $recipient)
                    TextField("Amount in satoshis", text: $amount)
                    TextField("Maximum fee in satoshis (optional)", text: $maxFee)
                    Button("Preview Payment") {
                        send("send_prepare", [
                            "send_ticket": payment.ticket, "recipient": recipient,
                            "amount_sat": amount, "max_fee_sat": maxFee
                        ])
                    }
                    .disabled(recipient.isEmpty || amount.isEmpty)
                } else {
                    if let recipient = payment.recipient {
                        LabeledContent("Recipient") { Text(recipient).textSelection(.enabled) }
                    }
                    if let amount = payment.amount { LabeledContent("Amount", value: satoshis(amount)) }
                    if let fee = payment.fee { LabeledContent("Miner fee", value: satoshis(fee)) }
                    if let total = payment.total { LabeledContent("Total debit", value: satoshis(total)) }
                    if let change = payment.change { LabeledContent("Change", value: satoshis(change)) }
                    if let maximum = payment.maxFee { LabeledContent("Maximum fee", value: satoshis(maximum)) }
                    if let state = payment.state { LabeledContent("Status", value: state) }
                    if let txid = payment.transactionId {
                        LabeledContent("Transaction ID") { Text(txid).textSelection(.enabled) }
                    }
                    if let review = payment.reviewFields {
                        Button("Approve and Send") { send("send_review", review) }
                    }
                    if payment.canResume {
                        Button("Check or Resume Payment") { send("send_resume", ["send_ticket": payment.ticket]) }
                    }
                    if payment.canClear {
                        Button("Clear Saved Payment") {
                            send("send_clear", ["send_ticket": payment.ticket])
                            recipient = ""
                            amount = ""
                            maxFee = ""
                        }
                    }
                }
            } else {
                Text("Payment status unavailable.").foregroundStyle(.secondary)
            }
        }
    }

    private func satoshis(_ amount: UInt64) -> String {
        "\(amount.formatted()) sat"
    }
}

private enum AccountMode: String, Identifiable {
    case create, restore, pair

    var id: Self { self }

    var title: String {
        switch self {
        case .create: "Create a Wallet"
        case .restore: "Restore a Wallet"
        case .pair: "Pair a Runner Wallet"
        }
    }
}

private struct AccountForm: View {
    let mode: AccountMode
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var network = "mainnet"
    @State private var vault = ""
    @State private var confirmation = ""
    @State private var vaultFormat = "single-line"
    @State private var words = ""
    @State private var seed = ""
    @State private var seedConfirm = ""
    @State private var seedFormat = "single-line"
    @State private var path = ""
    @State private var expected = ""
    @State private var connection = "offline"
    @State private var peer = ""
    @State private var pairing = ""
    @State private var inbox = ""
    @State private var acknowledgments = ""

    var body: some View {
        VStack(alignment: .leading) {
            Text(mode.title).font(.title2).padding([.top, .horizontal], 20)
            Form {
                Section {
                    TextField("Wallet name", text: $name)
                    if mode != .pair {
                        Picker("Network", selection: $network) {
                            Text("Mainnet").tag("mainnet")
                            Text("Chipnet").tag("chipnet")
                        }
                    }
                    SecureField("Vault passphrase", text: $vault)
                    SecureField("Confirm vault passphrase", text: $confirmation)
                    VaultFormatControl(format: $vaultFormat)
                }
                if mode == .pair {
                    Section("Private Handoff") {
                        TextField("Owner pairing directory", text: $pairing)
                        TextField("Private inbox directory", text: $inbox)
                        TextField("Acknowledgment directory", text: $acknowledgments)
                        TextField("First receive CashAddr", text: $expected)
                    }
                } else {
                    if mode == .restore {
                        Section("Recovery") {
                            SecureField("English recovery words", text: $words)
                            TextField("Known first receive CashAddr (optional)", text: $expected)
                        }
                    }
                    DisclosureGroup("Advanced Account Options") {
                        TextField("BIP32 account path", text: $path, prompt: Text("Network default"))
                        Picker("Seed passphrase format", selection: $seedFormat) {
                            Text("Single line").tag("single-line")
                            Text("Exact UTF-8 hex").tag("utf8-hex")
                        }
                        SecureField("BIP39 seed passphrase (optional)", text: $seed)
                        if mode == .create {
                            SecureField("Confirm BIP39 seed passphrase", text: $seedConfirm)
                        }
                    }
                }
                Section("Chain Connection") {
                    Picker("Connection", selection: $connection) {
                        Text("Work offline").tag("offline")
                        Text("Connect to public BCH Mainnet").tag("discover")
                        Text("Use a specific BCH peer").tag("peer")
                    }
                    if connection == "peer" {
                        TextField("BCH peer IP:port", text: $peer)
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button(mode.title, action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.isEmpty || vault.isEmpty || confirmation.isEmpty)
            }
            .padding(20)
        }
        .frame(width: 570, height: 510)
    }

    private func submit() {
        var fields = [
            "name": name, "vault": vault, "vault-confirm": confirmation, "vault-format": vaultFormat,
            "connection": connection, "expected": expected
        ]
        if connection == "peer" { fields["peer"] = peer }
        if mode == .pair {
            fields["pairing"] = pairing
            fields["inbox"] = inbox
            fields["ack-directory"] = acknowledgments
        } else {
            fields["network"] = network
            fields["path"] = path
            fields["seed"] = seed
            fields["seed-format"] = seedFormat
            if mode == .create {
                fields["seed-confirm"] = seedConfirm
            } else {
                fields["words"] = words
            }
        }
        send(mode.rawValue, fields)
        vault = ""
        confirmation = ""
        words = ""
        seed = ""
        seedConfirm = ""
        dismiss()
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

private enum ProtectedAction: Identifiable {
    case backup, connect

    var id: Self { self }
    var request: String { self == .backup ? "backup" : "connect-public" }
    var title: String { self == .backup ? "Show Recovery Words" : "Find and Save a BCH Peer" }
}

private struct ProtectedForm: View {
    let action: ProtectedAction
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var vault = ""
    @State private var format = "single-line"

    var body: some View {
        Form {
            Section(action.title) {
                SecureField("Vault passphrase", text: $vault)
                VaultFormatControl(format: $format)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button(action.title) {
                    send(action.request, ["vault": vault, "vault-format": format])
                    vault = ""
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(vault.isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
    }
}

private struct RecoveryWordsView: View {
    let backup: RecoveryBackup
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Recovery Words").font(.title2)
            Text(backup.words).font(.system(.body, design: .monospaced)).privacySensitive()
            LabeledContent("Network", value: backup.network.capitalized)
            LabeledContent("Account path", value: backup.path)
            Text(backup.seedPassphrase
                 ? "Record the words, network and path privately. Back up the exact seed passphrase you chose."
                 : "Record the words, network and path privately. Use an empty BIP39 seed passphrase.")
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 480)
    }
}
