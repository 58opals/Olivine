import SwiftUI

enum MonitorManagementRoute: String, CaseIterable, Identifiable {
    case earlierMonitors, importMonitor, hiddenMonitors, stopAccess, manageWallet, restoreWallet, recoverFunds, reviewUpdate, pairWallet

    var id: Self { self }

    var title: String {
        switch self {
        case .earlierMonitors: "Review Earlier Pairing"
        case .importMonitor: "Import Monitor Offer"
        case .hiddenMonitors: "Hidden Monitors"
        case .stopAccess: "Stop Access"
        case .manageWallet: "Manage a Named Wallet"
        case .restoreWallet: "Restore a Restricted Wallet"
        case .recoverFunds: "Recover Wallet Funds"
        case .reviewUpdate: "Review Executable Update"
        case .pairWallet: "Pair an Earlier Runner Wallet"
        }
    }
}

struct StopAccessView: View {
    let session: WalletSession

    @Environment(\.dismiss) private var dismiss
    @State private var vault = ""
    @State private var format = "single-line"

    var body: some View {
        Form {
            if let error = session.monitorError ?? session.error {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            }
            if let monitor = session.monitor, let access = monitor.localAccess {
                Section("Stop Access") {
                    LabeledContent("Account", value: monitor.title)
                    LabeledContent("Status", value: access.title)
                    switch access {
                    case .lastReported, .unavailable, .stopUnconfirmed:
                        Text("Stopping access revokes the local client's wallet grant and keeps the monitor and its history. Copies of the account key remain usable.")
                            .foregroundStyle(.secondary)
                        SecureField("Owner vault passphrase", text: $vault).privacySensitive()
                        VaultFormatControl(format: $format)
                        Button("Stop Client Access", role: .destructive) {
                            let fields = ["name": monitor.name, "confirm": "yes", "vault": vault, "vault-format": format]
                            vault = ""
                            session.send("monitor_stop_access", fields)
                        }
                        .disabled(vault.isEmpty || session.isBusy)
                    case .cleanupPending:
                        Text("The grant is revoked. Retry to remove the matching registration from the local client.")
                            .foregroundStyle(.secondary)
                        Button("Retry Registration Cleanup") {
                            session.send("monitor_retry_stop_cleanup", ["name": monitor.name])
                        }
                        .disabled(session.isBusy)
                    case .stopped:
                        Text("The grant is revoked and the registration was removed.")
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                Text("Select a local agent wallet to manage its client access.")
                    .foregroundStyle(.secondary)
            }
            HStack {
                if session.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(session.monitor?.localAccess?.revocationConfirmed == true ? "Done" : "Cancel", role: .cancel) {
                    vault = ""
                    dismiss()
                }
                .disabled(session.isBusy)
            }
        }
        .formStyle(.grouped)
        .presentationSizing(.form)
        .interactiveDismissDisabled(session.isBusy)
        .onChange(of: session.monitor?.name) { vault = ""; dismiss() }
        .onDisappear { vault = "" }
    }
}

struct HiddenMonitorsView: View {
    let session: WalletSession

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading) {
            Form {
                if let error = session.monitorError ?? session.error {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                }
                if session.hiddenMonitors.isEmpty {
                    Text("No hidden monitors.")
                        .foregroundStyle(.secondary)
                } else {
                    Section("Hidden Monitors") {
                        ForEach(session.hiddenMonitors) { monitor in
                            LabeledContent {
                                Button("Show in Sidebar") { session.send("monitor_show", ["name": monitor.id]) }
                                    .accessibilityLabel("Show \(monitor.displayName) in Sidebar")
                            } label: {
                                Text(monitor.displayName)
                                Text(monitor.network == "mainnet" ? "Mainnet" : "Chipnet")
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .disabled(session.isBusy)
            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom])
        }
        .presentationSizing(.form)
    }
}

struct ExecutableUpdateView: View {
    let session: WalletSession

    @Environment(\.dismiss) private var dismiss
    @State private var vault = ""
    @State private var copyStatus: ActivationCopyStatus?

    var body: some View {
        VStack(alignment: .leading) {
            Form {
                if let error = session.monitorError ?? session.error {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                }
                if let monitor = session.monitor {
                    Section("Executable Update") {
                        LabeledContent("Account", value: monitor.title)
                        if let review = session.executableUpdate {
                            LabeledContent("Installation", value: review.installation)
                            digest("Current revision \(review.previousRevision)", value: review.previousSha256)
                            digest("Replacement revision \(review.revision)", value: review.replacementSha256)
                            ReviewTimeline(deadlines: review.status == .pending ? [TimeInterval(review.expiresAt)] : []) { now in
                                let status = review.status(at: now)
                                decision(review, status: status)
                                if session.executableUpdateAutomatic == true,
                                   status != .pending || session.error != nil || session.monitorError != nil {
                                    Button("Check for Update", action: openReview)
                                }
                            }
                        } else if session.executableUpdateAutomatic == false {
                            Text("Paste the signed proposal supplied by the protected installer.")
                                .foregroundStyle(.secondary)
                            pasteProposal
                        } else {
                            if session.executableUpdateAutomatic == true && session.error == nil {
                                Text("No verified replacement is waiting.")
                                    .foregroundStyle(.secondary)
                            }
                            Button("Check for Update", action: openReview)
                        }
                    }
                } else {
                    Text("Select the original shared account before reviewing its update.")
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            .disabled(session.isBusy)
            Divider()
            HStack {
                if session.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(session.executableUpdate?.status == .approved ? "Done" : "Cancel", role: .cancel) {
                    dismiss()
                }
                .disabled(session.isBusy)
            }
            .padding([.horizontal, .bottom])
        }
        .frame(minWidth: 520)
        .presentationSizing(.form)
        .interactiveDismissDisabled(session.isBusy)
        .task(id: session.monitor?.name) {
            if session.monitor != nil { openReview() }
        }
        .onDisappear {
            vault = ""
            session.clearExecutableUpdate()
        }
    }

    private func openReview() {
        vault = ""
        copyStatus = nil
        session.send("monitor_update_open")
    }

    private var pasteProposal: some View {
        PasteButton(payloadType: String.self) { records in
            guard let record = records.first else { return }
            vault = ""
            copyStatus = nil
            session.send("monitor_update_stage", ["record": record])
        }
    }

    @ViewBuilder
    private func decision(_ review: ExecutableUpdateReview, status: ExecutableUpdateReview.Status) -> some View {
        switch status {
        case .pending:
            LabeledContent("Review Before") {
                Text(Date(timeIntervalSince1970: TimeInterval(review.expiresAt)), format: .dateTime)
            }
            if session.executableUpdateAutomatic == false {
                Text("Compare both SHA-256 digests with the verified installation and replacement before approving.")
                    .foregroundStyle(.secondary)
            }
            SecureField("Owner vault passphrase", text: $vault).privacySensitive()
            Button("Approve Update") {
                guard session.executableUpdate == review,
                      let fields = review.confirmation(vault: vault, automatic: session.executableUpdateAutomatic == true)
                else {
                    vault = ""
                    return
                }
                vault = ""
                session.send("monitor_update_approve", fields)
            }
            .disabled(vault.isEmpty)
        case .approved:
            Label(session.executableUpdateAutomatic == true ? "Approval Delivered" : "Update Approved",
                  systemImage: "checkmark.circle")
            Text("The protected installer verifies and activates the replacement separately.")
                .foregroundStyle(.secondary)
            if session.executableUpdateAutomatic == false, let approval = review.approval {
                Button("Copy Approval") { copyStatus = copyActivationMessage(approval) }
                if let copyStatus {
                    Text(copyStatus == .copied ? "Approval copied." : "Could not copy the approval.")
                        .foregroundStyle(.secondary)
                }
            }
        case .expired:
            Text("This proposal expired. Ask the protected installer for a fresh proposal.")
                .foregroundStyle(.secondary)
                .onAppear { vault = "" }
            if session.executableUpdateAutomatic == false {
                pasteProposal
            }
        }
    }

    private func digest(_ label: String, value: String) -> some View {
        VStack(alignment: .leading) {
            Text("\(label) SHA-256")
            Text(verbatim: value).font(.body.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct MonitorAdmissionsView: View {
    let route: MonitorManagementRoute
    let session: WalletSession
    let showAllActivity: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var network = "mainnet"
    @State private var pairing = FileSelection()
    @State private var offer = FileSelection()
    @State private var expected = ""
    @State private var peer = ""
    @State private var submittedName: String?
    @State private var acceptedInstallation: String?

    var body: some View {
        VStack(alignment: .leading) {
            Form {
                if let error = session.monitorError ?? session.error {
                    Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                }
                ForEach(session.notices, id: \.self) { notice in Text(notice) }
                if let selected = session.monitor {
                    if selected.name == submittedName || selected.runnerName == acceptedInstallation {
                        Section("Monitor Added") {
                            Label(selected.title, systemImage: "checkmark.circle")
                        }
                    } else {
                        Section("All Activity") {
                            Text("Review earlier pairings and offers from All Activity.")
                            Button("Show All Activity", action: showAllActivity)
                        }
                    }
                } else if !session.isOpen || session.allActivity == nil {
                    Section("Monitor Unavailable") {
                        Button("Retry Monitor", action: session.retryMonitor)
                    }
                } else if route == .importMonitor {
                    importFields
                } else {
                    earlierPairings
                }
            }
            .formStyle(.grouped)
            .disabled(session.isBusy)
            Divider()
            HStack {
                if session.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }
                    .disabled(session.isBusy)
            }
            .padding([.horizontal, .bottom])
        }
        .presentationSizing(.form)
        .interactiveDismissDisabled(session.isBusy)
    }

    @ViewBuilder
    private var earlierPairings: some View {
        if let confirmation = session.pairingConfirmation {
            Section("Pairing Request") {
                Text("Compare both public signing keys with the independently authenticated pairing before confirming.")
                    .foregroundStyle(.secondary)
                pairingDetail("Runner public signing key", value: confirmation.runnerKey)
                pairingDetail("Mac public signing key", value: confirmation.macKey)
                pairingDetail("Request reference", value: confirmation.request)
                Button("Pair This Mac") { session.confirmEarlierPairing(confirmation.id) }
            }
        }
        if let installation = session.pairedMonitor {
            Section("Paired Installation") {
                LabeledContent("Installation", value: installation)
                Button("Add Monitor") {
                    acceptedInstallation = installation
                    session.acceptEarlierMonitor(installation)
                }
            }
        } else if let status = session.pairingStatus {
            Section("Paired Installation") { Text(verbatim: status) }
        } else if session.pairingConfirmation == nil {
            Section("Earlier Pairings") {
                Text("No authenticated pairing request or monitor delivery is waiting.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var importFields: some View {
        Section("Monitor Offer") {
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
            Button("Import Monitor") {
                guard pairing.isReady, offer.isReady else { return }
                submittedName = name
                session.send("monitor_enroll", [
                    "name": name, "network": network, "pairing": pairing.path, "offer": offer.path,
                    "expected": expected, "peer": peer
                ])
            }
            .disabled(name.isEmpty || !pairing.isReady || !offer.isReady || expected.isEmpty)
        }
    }

    private func pairingDetail(_ label: LocalizedStringKey, value: String) -> some View {
        LabeledContent(label) {
            Text(verbatim: value).font(.body.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct OwnerWalletForm: View {
    let route: MonitorManagementRoute
    let session: WalletSession
    let access: OwnerWalletAccess

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var reveal = RecoveryReveal()
    @State private var purpose = OwnerWalletRequest.Purpose.status
    @State private var name = ""
    @State private var network = "mainnet"
    @State private var vault = ""
    @State private var confirmation = ""
    @State private var vaultFormat = "single-line"
    @State private var words = ""
    @State private var seed = ""
    @State private var seedFormat = "single-line"
    @State private var path = ""
    @State private var expected = ""
    @State private var connection = "offline"
    @State private var peer = ""
    @State private var pairing = FileSelection()
    @State private var inbox = FileSelection()
    @State private var acknowledgments = FileSelection()
    @State private var operation: Task<Void, Never>?
    @State private var leaving = false
    @State private var visible = false
    @State private var result: OwnerWalletOutcome?
    @State private var failure: String?

    private var existing: Bool { route == .manageWallet }
    private var requestedPurpose: OwnerWalletRequest.Purpose {
        if route == .restoreWallet { return .restore }
        if route == .pairWallet { return .pair }
        return purpose
    }

    var body: some View {
        VStack {
            if let backup = reveal.backup, scenePhase == .active {
                RecoveryWordsView(backup: backup)
            } else {
                VStack(alignment: .leading) {
                    Form {
                        if let failure {
                            Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                        }
                        if let result {
                            outcome(result)
                        } else {
                            requestFields
                        }
                    }
                    .formStyle(.grouped)
                    .disabled(operation != nil)
                    Divider()
                    HStack {
                        if operation != nil {
                            ProgressView(leaving ? "Waiting for the wallet to lock…" : "Working…")
                                .controlSize(.small)
                        }
                        Spacer()
                        Button(result == nil ? "Cancel" : "Done", role: .cancel, action: leave)
                            .disabled(leaving)
                        if result == nil {
                            Button(requestedPurpose.title, action: submit)
                                .buttonStyle(.borderedProminent)
                                .disabled(operation != nil || !canSubmit)
                        } else {
                            Button("Another Operation") {
                                result = nil
                                failure = nil
                            }
                        }
                    }
                    .padding([.horizontal, .bottom])
                }
                .presentationSizing(.form)
            }
        }
        .interactiveDismissDisabled(operation != nil)
        .onAppear { visible = true }
        .onChange(of: scenePhase) {
            if scenePhase != .active { reveal.clear() }
        }
        .onChange(of: session.names, initial: true) {
            if existing && !name.isEmpty && !session.names.contains(name) {
                changeTarget("")
            }
        }
        .onDisappear {
            visible = false
            reveal.clear()
            operation?.cancel()
            clearSecrets()
            result = nil
        }
    }

    @ViewBuilder
    private var requestFields: some View {
        Section(route.title) {
            if existing {
                if session.names.isEmpty {
                    Text("No named wallets are available in the current catalog.").foregroundStyle(.secondary)
                } else {
                    Picker("Wallet", selection: walletTarget) {
                        Text("Choose a wallet").tag("")
                        ForEach(session.names, id: \.self) { value in Text(verbatim: value).tag(value) }
                    }
                    Picker("Operation", selection: $purpose) {
                        ForEach([OwnerWalletRequest.Purpose.status, .backup, .connect]) { use in
                            Text(use.title).tag(use)
                        }
                    }
                    .disabled(name.isEmpty)
                }
            } else {
                TextField("New wallet name", text: walletTarget)
                if route == .restoreWallet {
                    Picker("Network", selection: $network) {
                        Text("Mainnet").tag("mainnet")
                        Text("Chipnet").tag("chipnet")
                    }
                }
            }
            if !existing || !session.names.isEmpty {
                SecureField("Vault passphrase", text: $vault)
                    .privacySensitive()
                    .disabled(existing && name.isEmpty)
                if !existing {
                    SecureField("Confirm vault passphrase", text: $confirmation).privacySensitive()
                    vaultCheck.feedback("Vault passphrases don’t match.")
                }
                VaultFormatControl(format: $vaultFormat)
                Text("Olivine temporarily opens this wallet and locks it before showing the result.").foregroundStyle(.secondary)
            }
        }
        if route == .restoreWallet {
            Section("Recovery") {
                SecureField("English BIP39 recovery words", text: $words).privacySensitive()
                TextField("Known first receive CashAddr (optional)", text: $expected)
                DisclosureGroup("Advanced Account Options") {
                    TextField("BIP32 account path", text: $path, prompt: Text("Network default"))
                    Picker("Seed passphrase format", selection: $seedFormat) {
                        Text("Single line").tag("single-line")
                        Text("Exact UTF-8 hex").tag("utf8-hex")
                    }
                    SecureField("BIP39 seed passphrase (optional)", text: $seed).privacySensitive()
                }
                Text("The restored wallet is restricted and has no inherited installation grants.")
                    .foregroundStyle(.secondary)
            }
        } else if route == .pairWallet {
            Section("Authenticated Handoff") {
                MonitorPathField("Owner pairing directory", path: $pairing, kind: .folder)
                MonitorPathField("Private inbox directory", path: $inbox, kind: .folder)
                MonitorPathField("Acknowledgment directory", path: $acknowledgments, kind: .folder)
                TextField("First receive CashAddr", text: $expected)
                Text("This imports account keys into the owner’s wallet under the authenticated pairing.")
                    .foregroundStyle(.secondary)
            }
        }
        if !existing {
            Section("Chain Connection") {
                Picker("Connection", selection: $connection) {
                    Text("Work offline").tag("offline")
                    Text("Connect to public BCH Mainnet").tag("discover")
                    Text("Use a specific BCH peer").tag("peer")
                }
                if connection == "peer" { TextField("BCH peer IP:port", text: $peer) }
            }
        }
    }

    private func outcome(_ result: OwnerWalletOutcome) -> some View {
        Section("Wallet Locked") {
            LabeledContent("Wallet", value: result.wallet.name)
            LabeledContent("Network", value: networkTitle(result.wallet.network))
            LabeledContent("Connection", value: result.wallet.isOffline ? "Offline" : "Peer configured")
            if let height = result.wallet.height {
                LabeledContent(result.wallet.lastVerified ? "Last verified block" : "Scanned block", value: height.formatted())
            }
            LabeledContent("Confirmed at check", value: result.wallet.confirmed.map(satoshis) ?? "Unavailable")
            if !result.wallet.historyComplete { Text("Transaction history is incomplete.").foregroundStyle(.secondary) }
            if result.wallet.restricted {
                Label("Restricted recovery wallet", systemImage: "lock.shield")
            }
            if let pending = result.pendingOperation {
                LabeledContent("Saved payment", value: pending)
            }
            ForEach(Array(result.messages.enumerated()), id: \.offset) { _, message in
                Text(verbatim: message).textSelection(.enabled)
            }
        }
    }

    private var vaultCheck: PassphraseConfirmation { PassphraseConfirmation(vault, confirmation) }

    private var canSubmit: Bool {
        guard !name.isEmpty && !vault.isEmpty else { return false }
        if existing { return session.names.contains(name) }
        guard vaultCheck == .ready, connection != "peer" || !peer.isEmpty else { return false }
        if route == .restoreWallet { return !words.isEmpty }
        return pairing.isReady && inbox.isReady && acknowledgments.isReady && !expected.isEmpty
    }

    private var walletTarget: Binding<String> {
        Binding(get: { name }, set: changeTarget)
    }

    private func changeTarget(_ selection: String) {
        guard selection != name else { return }
        reveal.clear()
        clearSecrets()
        name = selection
    }

    private func submit() {
        guard canSubmit, operation == nil else { return }
        var fields = ["name": name, "vault": vault, "vault-format": vaultFormat]
        if !existing {
            fields.merge(["vault-confirm": confirmation, "connection": connection, "expected": expected]) { _, new in new }
            if connection == "peer" { fields["peer"] = peer }
            if route == .restoreWallet {
                fields.merge(["network": network, "path": path, "seed": seed, "seed-format": seedFormat, "words": words]) { _, new in new }
            } else {
                fields.merge(["pairing": pairing.path, "inbox": inbox.path, "ack-directory": acknowledgments.path]) { _, new in new }
            }
        }
        let request = OwnerWalletRequest(purpose: requestedPurpose, fields: fields)
        guard request.purpose != .backup || (visible && scenePhase == .active) else { return }
        let revealID = request.purpose == .backup ? reveal.begin() : nil
        clearSecrets()
        failure = nil
        operation = Task {
            do {
                var reply = try await access.perform(request)
                if visible && !leaving {
                    let backup = reply.takeBackup()
                    if let revealID {
                        reveal.finish(backup, for: revealID, active: scenePhase == .active)
                    }
                    result = reply
                }
            } catch is CancellationError {
                if visible { dismiss() }
            } catch {
                if visible { failure = error.localizedDescription }
            }
            operation = nil
            leaving = false
            if visible { session.retryMonitor() }
        }
    }

    private func leave() {
        reveal.clear()
        clearSecrets()
        if let operation {
            leaving = true
            operation.cancel()
        } else {
            result = nil
            dismiss()
        }
    }

    private func clearSecrets() {
        vault = ""
        confirmation = ""
        words = ""
        seed = ""
    }
}
