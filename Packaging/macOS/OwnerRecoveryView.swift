import SwiftUI

struct OwnerRecoveryReply: Decodable {
    let source: String?
    let destinationWallet: String?
    let backup: RecoveryBackup?
    let backupVerified: Bool?
    let operation: OwnerRecoveryOperation?
    let operations: [OwnerRecoveryOperation]?
    let progress: RecoveryScanProgress?
    let error: String?
}

struct RecoverySweepPoint: Decodable {
    let height: UInt64
    let hash: String
}

struct RecoveryScanProgress: Decodable {
    let status: String
    let detail: String
    let selectedTip: RecoverySweepPoint
    let scannedTip: RecoverySweepPoint?
}

struct OwnerRecoveryOperation: Decodable, Identifiable {
    struct Report: Decodable {
        struct Coverage: Decodable {
            let firstHeight: UInt64
            let receiveEndExclusive: UInt64
            let changeEndExclusive: UInt64
            let immatureSat: String
            let tokenOutputSat: String
        }

        let operationId: String
        let previewDigest: String
        let status: String
        let destination: String
        let amountSat: String
        let feeSat: String
        let totalDebitSat: String
        let tip: RecoverySweepPoint
        let coverage: Coverage
        let supportingBlock: RecoverySweepPoint?
        let txid: String?
        let attempts: Int
    }

    let report: Report
    let expiresAt: TimeInterval
    let canRetry: Bool
    var id: String { report.operationId }

    func status(at now: TimeInterval) -> String {
        report.status == "prepared" && now >= expiresAt ? "expired" : report.status
    }

    func title(at now: TimeInterval) -> String {
        switch status(at: now) {
        case "prepared": "Ready for review"
        case "expired": "Quote expired"
        case "chainChanged": "Chain changed"
        case "submissionUncertain": "Submission uncertain"
        case "conflicted": "Competing payment confirmed"
        case "confirmed": "Confirmed"
        default: "Status unavailable"
        }
    }

    func reviewFrame(backupVerified: Bool, current: Bool, now: TimeInterval = Date.now.timeIntervalSince1970) -> [String: String]? {
        guard current else { return nil }
        switch status(at: now) {
        case "prepared" where backupVerified && report.attempts == 0 && report.txid == nil:
            return ["action": "approve", "digest": report.previewDigest]
        case "submissionUncertain" where canRetry && report.attempts > 0 && report.txid != nil:
            return ["action": "retry", "digest": report.previewDigest]
        default:
            return nil
        }
    }
}

struct OwnerRecoveryView: View {
    let wallets: [String]
    let access: OwnerWalletAccess
    let refreshWallets: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var transport: WalletAppProcess?
    @State private var task: Task<Void, Never>?
    @State private var visible = false
    @State private var source: String?
    @State private var destination: String?
    @State private var sourceName = ""
    @State private var peer = ""
    @State private var destinationName = ""
    @State private var create = true
    @State private var vault = ""
    @State private var confirmation = ""
    @State private var vaultFormat = "single-line"
    @Environment(\.scenePhase) private var scenePhase
    @State private var reveal = RecoveryReveal()
    @State private var backupVerified = false
    @State private var word4 = ""
    @State private var word11 = ""
    @State private var word19 = ""
    @State private var operations: [OwnerRecoveryOperation] = []
    @State private var selected: String?
    @State private var current = false
    @State private var progress: RecoveryScanProgress?
    @State private var failure: String?

    var body: some View {
        VStack(alignment: .leading) {
            if let backup = reveal.backup, scenePhase == .active {
                RecoveryWordsView(backup: backup, done: { reveal.clear() })
            } else {
                reviewForm
            }
        }
        .presentationSizing(.form)
        .onAppear { visible = true }
        .onChange(of: scenePhase) {
            if scenePhase != .active { reveal.clear() }
        }
        .onDisappear {
            visible = false
            task?.cancel()
            lock()
            refreshWallets()
        }
    }

    private var reviewForm: some View {
        VStack(alignment: .leading) {
            Form {
                if let failure {
                    Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                }
                if let source {
                    Section("Restored Wallet") {
                        LabeledContent("Wallet", value: source)
                        Button("Check Chain and Saved Operations") { send(["action": "inspect"]) }
                        if let progress {
                            Text(verbatim: progress.detail).foregroundStyle(.secondary)
                            LabeledContent("Saved selected block", value: progress.selectedTip.height.formatted())
                            if let scanned = progress.scannedTip {
                                LabeledContent("Saved scanned block", value: scanned.height.formatted())
                            }
                        }
                    }
                    if !operations.isEmpty { savedOperations }
                    destinationForm
                } else {
                    sourceForm
                }
            }
            .formStyle(.grouped)
            .disabled(task != nil)
            Divider()
            HStack {
                if task != nil { ProgressView("Checking recovery…").controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }
            }
            .padding([.horizontal, .bottom])
        }
    }

    private var sourceForm: some View {
        Section("Restricted Mainnet Restore") {
            Picker("Wallet", selection: $sourceName) {
                Text("Choose a restored wallet").tag("")
                ForEach(wallets, id: \.self) { Text(verbatim: $0).tag($0) }
            }
            SecureField("Restored wallet passphrase", text: $vault).privacySensitive()
            VaultFormatControl(format: $vaultFormat)
            TextField("BCH peer IP:port", text: $peer, prompt: Text("Use the saved peer"))
            Button("Unlock for Recovery") {
                send(["action": "open", "name": sourceName, "vault": vault, "vault-format": vaultFormat, "peer": peer])
            }
            .disabled(!wallets.contains(sourceName) || vault.isEmpty)
        }
        .onChange(of: sourceName) { clearSecrets() }
    }

    private var vaultCheck: PassphraseConfirmation { PassphraseConfirmation(vault, confirmation) }

    private var canOpenDestination: Bool {
        !destinationName.isEmpty && !vault.isEmpty && (!create || vaultCheck == .ready)
    }

    @ViewBuilder
    private var destinationForm: some View {
        Section("Owner Destination") {
            if let destination {
                LabeledContent("Wallet", value: destination)
                if backupVerified {
                    Label("Backup verified", systemImage: "checkmark.circle")
                    Button("Prepare Exact Sweep") { send(["action": "prepare"]) }
                } else {
                    Button("Show Destination Recovery Words…") { send(["action": "destinationBackup"]) }
                    Text("Record the words privately. Enter these words from your saved copy.")
                    SecureField("Word 4", text: $word4).privacySensitive()
                    SecureField("Word 11", text: $word11).privacySensitive()
                    SecureField("Word 19", text: $word19).privacySensitive()
                    Button("Verify Backup") {
                        send(["action": "verifyDestination", "word4": word4, "word11": word11, "word19": word19])
                    }
                    .disabled(word4.isEmpty || word11.isEmpty || word19.isEmpty)
                }
            } else {
                Picker("Destination", selection: $create) {
                    Text("Create a new owner wallet").tag(true).disabled(!operations.isEmpty)
                    Text("Open the previously reserved wallet").tag(false)
                }
                if create {
                    TextField("New wallet name", text: $destinationName)
                } else {
                    Picker("Wallet", selection: $destinationName) {
                        Text("Choose a wallet").tag("")
                        ForEach(wallets.filter { $0 != source }, id: \.self) { Text(verbatim: $0).tag($0) }
                    }
                }
                SecureField("Destination vault passphrase", text: $vault).privacySensitive()
                if create {
                    SecureField("Confirm vault passphrase", text: $confirmation).privacySensitive()
                    vaultCheck.feedback("Vault passphrases don’t match.")
                }
                VaultFormatControl(format: $vaultFormat)
                Button(create ? "Create Owner Wallet" : "Open Owner Wallet") {
                    guard canOpenDestination else { return }
                    var fields = ["action": create ? "createDestination" : "openDestination", "name": destinationName,
                                  "vault": vault, "vault-format": vaultFormat]
                    if create { fields["vault-confirm"] = confirmation }
                    send(fields)
                }
                .disabled(!canOpenDestination)
            }
        }
        .onChange(of: create) {
            destinationName = ""
            clearSecrets()
        }
        .onChange(of: destinationName) { clearSecrets() }
    }

    @ViewBuilder
    private var savedOperations: some View {
        let deadlines = operations.filter { $0.report.status == "prepared" }.map(\.expiresAt)
        ReviewTimeline(deadlines: deadlines) { now in
            Section("Sweep Review") {
                Picker("Operation", selection: $selected) {
                    ForEach(operations) { operation in
                        Text("\(operation.title(at: now)) · \(operation.id.prefix(8))").tag(Optional(operation.id))
                    }
                }
                if let operation = operations.first(where: { $0.id == selected }) {
                    operationDetails(operation, now: now)
                }
            }
        }
    }

    private func operationDetails(_ operation: OwnerRecoveryOperation, now: TimeInterval) -> some View {
        let report = operation.report
        return Group {
            LabeledContent("Status", value: operation.title(at: now))
            LabeledContent("Destination") { Text(verbatim: report.destination).textSelection(.enabled) }
            LabeledContent("Amount", value: amount(report.amountSat))
            LabeledContent("Miner fee", value: amount(report.feeSat))
            LabeledContent("Total debit", value: amount(report.totalDebitSat))
            LabeledContent("Verified block", value: report.tip.height.formatted())
            LabeledContent("Receive and change coverage") {
                Text("From block \(report.coverage.firstHeight.formatted()). Receive indices below \(report.coverage.receiveEndExclusive.formatted()), change below \(report.coverage.changeEndExclusive.formatted()).")
            }
            LabeledContent("Excluded") {
                Text("\(amount(report.coverage.immatureSat)) immature · \(amount(report.coverage.tokenOutputSat)) in token outputs")
            }
            if let block = report.supportingBlock {
                LabeledContent("Supporting block", value: block.height.formatted())
            }
            if let txid = report.txid {
                LabeledContent("Transaction ID") { Text(verbatim: txid).textSelection(.enabled) }
            }
            if operation.status(at: now) == "prepared" {
                LabeledContent("Quote expires") { Text(Date(timeIntervalSince1970: operation.expiresAt), style: .time) }
            } else if operation.status(at: now) == "expired" {
                Text("Check Chain and Saved Operations before preparing a new sweep.")
                    .foregroundStyle(.secondary)
            }
            if report.status == "confirmed" {
                Text("Direct future deposits to the owner wallet. Old keys can still spend later deposits to the old addresses.")
                    .foregroundStyle(.secondary)
            }
            if let frame = operation.reviewFrame(backupVerified: backupVerified, current: current, now: now) {
                Button(frame["action"] == "approve" ? "Approve This Sweep" : "Retry This Signed Transaction") {
                    guard let selectedOperation = operations.first(where: { $0.id == selected }),
                          selectedOperation.id == operation.id,
                          selectedOperation.reviewFrame(backupVerified: backupVerified, current: current) == frame else {
                        current = false
                        failure = "Check Chain and Saved Operations to refresh this sweep review."
                        return
                    }
                    send(frame)
                }
            }
        }
    }

    private func amount(_ text: String) -> String {
        UInt64(text).map(satoshis) ?? text
    }

    private func send(_ fields: [String: String]) {
        guard task == nil else { return }
        let showingWords = fields["action"] == "destinationBackup"
        guard !showingWords || (visible && scenePhase == .active) else { return }
        let revealID = showingWords ? reveal.begin() : nil
        clearSecrets()
        failure = nil
        task = Task {
            defer { task = nil }
            do {
                if transport == nil {
                    let child = try await access.beginRecovery()
                    guard visible, !Task.isCancelled else {
                        try? child.connection.requests.close()
                        return
                    }
                    transport = child
                }
                guard let connection = transport?.connection else { return }
                var reply = try await connection.recovery(fields)
                guard visible else { return }
                if let name = reply.source {
                    source = name
                    reply = try await connection.recovery(["action": "inspect"])
                    guard visible else { return }
                }
                guard !Task.isCancelled else { return }
                if let revealID, reply.error == nil {
                    reveal.finish(reply.backup, for: revealID, active: scenePhase == .active)
                }
                apply(reply)
            } catch {
                guard visible, !Task.isCancelled else { return }
                lock()
                failure = "The recovery session ended. Unlock the restored wallet and check its saved operations."
            }
        }
    }

    private func apply(_ reply: OwnerRecoveryReply) {
        failure = reply.error
        progress = reply.progress
        if reply.error != nil || reply.progress != nil { current = false }
        if let name = reply.destinationWallet {
            destination = name
            backupVerified = false
            current = false
        }
        if let verified = reply.backupVerified {
            backupVerified = verified
            current = false
        }
        if let rows = reply.operations {
            operations = rows
            if !rows.isEmpty && destination == nil { create = false }
            current = true
            if !rows.contains(where: { $0.id == selected }) {
                selected = rows.last(where: { $0.report.status == "submissionUncertain" || $0.report.status == "prepared" })?.id ?? rows.last?.id
            }
        }
        if let operation = reply.operation {
            operations.removeAll { $0.id == operation.id }
            operations.append(operation)
            selected = operation.id
            current = true
        }
    }

    private func lock() {
        clearSecrets()
        reveal.clear()
        backupVerified = false
        try? transport?.connection.requests.close()
        transport = nil
        source = nil
        destination = nil
        operations = []
        selected = nil
        current = false
        progress = nil
    }

    private func clearSecrets() {
        vault = ""
        confirmation = ""
        word4 = ""
        word11 = ""
        word19 = ""
    }
}
