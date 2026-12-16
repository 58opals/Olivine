import Darwin
import Foundation
import Observation

struct WalletReply: Decodable {
    let names: [String]
    let messages: [String]
    let wallet: WalletOverview?
    let payment: PendingWalletOperation?
    let error: String?
    let backup: RecoveryBackup?
    let pairingConfirmation: PairingConfirmation?
    let pairedMonitor: String?
    let pairingStatus: String?
    let monitor: MonitorOverview?
    let hiddenMonitors: [HiddenMonitor]?
    let allActivity: AllMonitorActivity?
    let enrollment: AgentEnrollment?
    let protectedEnrollment: ProtectedEnrollment?
    let protectedLaunch: Bool?
    let enrollmentCopy: String?
    let enrollmentWords: RecoveryBackup?
    let localEnrollment: LocalAgentEnrollment?
    let localEnrollmentWords: RecoveryBackup?
    let recoveryProof: String?
    let executableUpdate: ExecutableUpdateReview?
    let executableUpdateAutomatic: Bool?
}

struct HiddenMonitor: Decodable, Identifiable {
    let name: String
    let displayName: String
    let network: String
    var id: String { name }
}

struct ExecutableUpdateReview: Decodable, Equatable {
    enum Status: String, Decodable { case pending, approved, expired }

    let status: Status
    let enrollment: String
    let installation: String
    let review: String
    let previousRevision: String
    let previousSha256: String
    let revision: String
    let replacementSha256: String
    let expiresAt: UInt64
    let approval: String?

    func status(at now: TimeInterval) -> Status {
        status == .pending && now >= TimeInterval(expiresAt) ? .expired : status
    }

    func confirmation(
        vault: String, automatic: Bool = false, now: TimeInterval = Date.now.timeIntervalSince1970
    ) -> [String: String]? {
        guard status(at: now) == .pending, !vault.isEmpty else { return nil }
        var fields = ["enrollment": enrollment, "review": review, "approve": "yes", "vault": vault]
        if automatic { fields["automatic"] = "yes" }
        return fields
    }
}

struct PairingConfirmation: Decodable {
    let id: String
    let owner: String
    let request: String
    let runnerKey: String
    let macKey: String
}

struct WalletOverview: Decodable {
    let name: String
    let network: String
    let isOffline: Bool
    let canConnectPublic: Bool
    let restricted: Bool
    let height: UInt64?
    let confirmed: UInt64?
    let lastVerified: Bool
    let historyComplete: Bool
    let transactions: [WalletTransaction]
    let blocker: String?
}

struct WalletTransaction: Decodable, Identifiable {
    let id: String
    let height: UInt64
    let incoming: UInt64
    let outgoing: UInt64
    let fee: UInt64?
    let paid: UInt64?
    let delta: Int64?
    let blockTime: UInt64?
    private let confirmedBy: String?

    var attributedInstallation: String? {
        outgoing > 0 ? confirmedBy : nil
    }

    func balanceChange(locale: Locale = .current) -> String {
        let amount: UInt64
        let sign: String
        if incoming >= outgoing {
            amount = incoming - outgoing
            sign = amount == 0 ? "" : "+"
        } else {
            amount = outgoing - incoming
            sign = "−"
        }
        return "\(sign)\(amount.formatted(.number.locale(locale))) sat"
    }
}

struct MonitorOverview: Decodable {
    let name: String
    let displayName: String?
    let runnerName: String
    let network: String
    let path: String
    let platform: String?
    let identity: String
    let receiveAddress: String
    let localWallet: Bool?
    let localAccess: LocalAccess?
    let retirement: Retirement?
    let paymentEvidence: PaymentEvidence?
    let canSetPeer: Bool?
    let receivePreview: String?
    let changePreview: String?
    let status: ChainStatus
    let height: UInt64?
    let blockHash: String?
    let lastChecked: UInt64?
    let confirmed: UInt64?
    let historyComplete: Bool
    let lastVerifiedHistoryComplete: Bool?
    let chainProgress: ChainProgress?
    let coverageStart: UInt64?
    let receiveEnd: UInt32
    let changeEnd: UInt32
    let transactions: [WalletTransaction]
    let permissions: Permissions?
    let recoveryConfigured: Bool
    let recoveryHandoffAvailable: Bool?
    let deliveredBackupAvailable: Bool?
    var title: String { displayName ?? name }

    enum Retirement: String, Decodable {
        case retired, unavailable
    }

    struct PaymentEvidence: Decodable {
        let retainedAdmission: Bool
        let chainCoverage: ChainCoverage

        static let unavailable = Self(retainedAdmission: false, chainCoverage: .unavailable)

        var title: String { retainedAdmission ? "Payment confirmation unknown" : "Pending status unavailable" }

        enum ChainCoverage: String, Decodable {
            case current, incomplete, stale, unavailable

            var title: String {
                switch self {
                case .current: "Chain coverage verified"
                case .incomplete: "Chain coverage incomplete"
                case .stale: "Chain evidence is stale"
                case .unavailable: "Chain evidence unavailable"
                }
            }
        }
    }

    enum LocalAccess: String, Decodable {
        case lastReported, unavailable, stopUnconfirmed, cleanupPending, stopped

        var title: String {
            switch self {
            case .lastReported: "Last reported"
            case .unavailable: "No authenticated report"
            case .stopUnconfirmed: "Stop unconfirmed"
            case .cleanupPending: "Access stopped, cleanup pending"
            case .stopped: "Access stopped"
            }
        }

        var revocationConfirmed: Bool { self == .cleanupPending || self == .stopped }
    }

    struct ChainProgress: Decodable {
        struct Tip: Decodable {
            let height: UInt64
            let blockHash: String
        }

        let selectedTip: Tip
        let scannedTip: Tip?
    }

    enum ChainStatus: String, Decodable {
        case connected, disconnected, syncing, offline, stale, unavailable

        var title: String {
            switch self {
            case .connected: "Connected"
            case .disconnected: "Disconnected"
            case .syncing: "Syncing"
            case .offline: "Offline"
            case .stale: "Chain data is stale"
            case .unavailable: "Chain data unavailable"
            }
        }

        var symbol: String {
            switch self {
            case .connected: "network"
            case .disconnected, .offline, .unavailable: "network.slash"
            case .syncing: "arrow.trianglehead.clockwise"
            case .stale: "clock"
            }
        }
    }

    struct Permissions: Decodable {
        let observedAt: UInt64
        let source: String
        let spending: String
        let clientGrant: String?
        private let review: ReviewPreference?
        let capabilityNames: [String]?
        let stale: Bool

        var chatReviewLabel: String {
            guard let review else { return "Unreported" }
            return review.label ?? "Unavailable"
        }

        private struct ReviewPreference: Decodable {
            let label: String?

            init(from decoder: any Decoder) throws {
                switch try? decoder.singleValueContainer().decode(String.self) {
                case "ask": label = "Ask in chat"
                case "default": label = "Use default"
                default: label = nil
                }
            }
        }
    }

    var activityStatusTitle: String {
        switch status {
        case .connected: "Connected"
        case .disconnected: "Disconnected"
        case .syncing: chainProgress == nil ? "Waiting for chain data" : "Verifying blocks"
        case .offline: "Offline"
        case .stale: "Chain data is stale"
        case .unavailable: "Chain data unavailable"
        }
    }

    var balanceTitle: String {
        guard height != nil else { return "Verified balance" }
        return switch (status, lastVerifiedHistoryComplete ?? historyComplete) {
        case (.connected, true): "Verified balance"
        case (.connected, false): "Verified subtotal"
        case (_, true): "Last verified balance"
        case (_, false): "Last verified subtotal"
        }
    }

    func confirmations(for transaction: WalletTransaction) -> UInt64? {
        guard let height, height >= transaction.height else { return nil }
        let (confirmations, overflow) = (height - transaction.height).addingReportingOverflow(1)
        return overflow ? nil : confirmations
    }
}

struct AllMonitorActivity: Decodable {
    let accounts: [Account]
    let networks: [Network]
    let transactions: [Transaction]

    struct Account: Decodable, Identifiable {
        let name: String
        let displayName: String?
        let network: String?
        let platform: String?
        let status: MonitorOverview.ChainStatus
        var id: String { name }
        var title: String { displayName ?? name }
    }

    struct Network: Decodable, Identifiable {
        let network: String
        let complete: Bool
        let current: Bool
        let height: UInt64?
        let blockHash: String?
        let confirmed: UInt64?
        let checkedAt: UInt64?
        var id: String { network }
    }

    struct Transaction: Decodable {
        let id: String
        let network: String
        let accounts: [Observation]
        let conflictingBlocks: Bool
        let height: UInt64?
        let blockTime: UInt64?
        let confirmations: UInt64?
        let delta: Int64?
        let fee: UInt64?
        let transfer: UInt64?

        struct Observation: Decodable, Identifiable {
            let name: String
            let displayName: String?
            let incoming: UInt64
            let outgoing: UInt64
            let delta: Int64?
            let confirmedBy: String?
            let paid: UInt64?
            var id: String { name }
            var title: String { displayName ?? name }
        }
    }
}

struct ProtectedEnrollment: Decodable {
    let identityCreated: Bool
    let network: String?
    let unavailable: String?
}

struct AgentEnrollment: Decodable {
    enum Stage: String, Decodable {
        case wallet, recovery, access, reply, checkingChain, ready
    }

    struct SharedAccess: Decodable {
        let scope: String
        let installation: String
        let installationId: String
        let client: String
        let expiresAt: UInt64?
    }

    let stage: Stage
    let name: String
    let network: String
    let defaultPath: String
    let path: String?
    let platform: String?
    let canReview: Bool?
    let needsRenewal: Bool?
    let monitorId: String?
    let sharedAccess: SharedAccess?
    let justCompleted: Bool?
    let completionBlocker: String?
    let protectedDelivery: Bool?
}

struct PendingWalletOperation: Decodable {
    let state: String?
    let canPrepare: Bool?

    var summary: String? {
        state ?? (canPrepare == false ? "Saved payment needs review" : nil)
    }
}

struct RecoveryBackup: Decodable, Identifiable {
    let words: String
    let network: String
    let path: String
    let seedPassphrase: Bool
    var id: String { path }
}

@MainActor
@Observable
final class WalletSession {
    private(set) var names: [String] = []
    private(set) var pairingConfirmation: PairingConfirmation?
    private(set) var pairedMonitor: String?
    private(set) var pairingStatus: String?
    private(set) var monitor: MonitorOverview?
    private(set) var hiddenMonitors: [HiddenMonitor] = []
    private(set) var allActivity: AllMonitorActivity?
    private(set) var enrollment: AgentEnrollment?
    private(set) var localEnrollment: LocalAgentEnrollment?
    private(set) var localEnrollmentError: String?
    private(set) var protectedEnrollment: ProtectedEnrollment?
    private(set) var executableUpdate: ExecutableUpdateReview?
    private(set) var executableUpdateAutomatic: Bool?
    private(set) var enrollmentCopy: String?
    private(set) var notices: [String] = []
    private(set) var error: String?
    private(set) var monitorError: String?
    private(set) var isBusy = false
    var recoveryProof: String?
    var isOpen: Bool { connection != nil }
    var showsEnrollmentReadiness: Bool {
        guard let enrollment, enrollment.stage == .ready, enrollment.justCompleted == true,
              let monitor, enrollment.monitorId == monitor.name else { return false }
        return enrollment.name == monitor.title && enrollment.network == monitor.network
            && monitor.status == .connected && monitor.historyComplete && monitor.recoveryConfigured
    }

    private let executable: URL?
    private let directory: URL?
    let usesProtectedLaunch: Bool
    @ObservationIgnored private var child: Process?
    @ObservationIgnored private var inheritedStart: Task<Void, Never>?
    @ObservationIgnored private var inheritedUsed = false
    private var connection: WalletConnection?
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private var actionVersion = 0
    @ObservationIgnored private var recoveryContext = 0
    private var addAgentPresentation: UUID?
    @ObservationIgnored private var pendingAddAgentStart: AddAgentRoute?
    @ObservationIgnored private var reopenRequested = false
    @ObservationIgnored private var unavailableMonitor: String?

    init(
        executable: URL? = Bundle.main.url(forAuxiliaryExecutable: "olivine"),
        directory: URL? = nil, usesProtectedLaunch: Bool = false
    ) {
        self.executable = executable
        self.directory = directory
        self.usesProtectedLaunch = usesProtectedLaunch
    }

    var ownerAccess: OwnerWalletAccess? {
        guard !usesProtectedLaunch, let executable else { return nil }
        return OwnerWalletAccess(executable: executable, directory: directory)
    }

    func start() {
        if usesProtectedLaunch {
            startInherited()
            return
        }
        if child != nil {
            if !isOpen { reopenRequested = true }
            return
        }
        do {
            let transport = try WalletAppProcess.start(executable: executable, directory: directory) { [weak self] process in
                Task { @MainActor in self?.didExit(process) }
            }
            child = transport.process
            connection = transport.connection
            send("monitor_watch_all")
        } catch {
            self.error = "Could not start the local monitor."
        }
    }

    private func startInherited() {
        guard inheritedStart == nil, !isOpen else { return }
        guard !inheritedUsed else {
            error = "Reopen Olivine through the protected installation."
            return
        }
        inheritedUsed = true
        inheritedStart = Task {
            defer { inheritedStart = nil }
            do {
                let inherited = try await WalletAppProcess.adopt(executable: executable)
                if Task.isCancelled {
                    await inherited.close()
                    return
                }
                connection = inherited
                send("monitor_watch_all")
            } catch {
                if !Task.isCancelled { self.error = "The protected owner launch could not be verified." }
            }
        }
    }

    func send(_ action: String, _ fields: [String: String] = [:]) {
        send(action, fields, accepting: nil, showWords: nil)
    }

    var initialAddAgentRoute: AddAgentRoute {
        let resumesPairing = enrollment.map { $0.stage != .ready } == true
        return usesProtectedLaunch || protectedEnrollment != nil || resumesPairing ? .paired : .local
    }

    func beginAddAgent(_ route: AddAgentRoute, presentation: UUID) {
        addAgentPresentation = presentation
        enrollmentCopy = nil
        localEnrollment = nil
        localEnrollmentError = nil
        pendingAddAgentStart = route
        startPendingAddAgent()
    }

    func endAddAgent(_ presentation: UUID) {
        guard addAgentPresentation == presentation else { return }
        addAgentPresentation = nil
        enrollmentCopy = nil
        pendingAddAgentStart = nil
        localEnrollment = nil
        localEnrollmentError = nil
    }

    func localEnrollment(for presentation: UUID) -> LocalAgentEnrollment? {
        addAgentPresentation == presentation ? localEnrollment : nil
    }

    func addAgentError(for presentation: UUID) -> String? {
        addAgentPresentation == presentation ? localEnrollmentError : nil
    }

    func queueEnrollmentCopy(_ record: String?, for presentation: UUID?) {
        guard let presentation, presentation == addAgentPresentation else { return }
        enrollmentCopy = record
    }

    func takeEnrollmentCopy() -> String? {
        guard let record = enrollmentCopy else { return nil }
        enrollmentCopy = nil
        return record
    }

    private func startPendingAddAgent() {
        guard !isBusy, isOpen, let route = pendingAddAgentStart else { return }
        pendingAddAgentStart = nil
        send(route == .local ? "local_enrollment_status" : "monitor_enrollment_start")
    }

    func confirmEarlierPairing(_ id: String) {
        guard monitor == nil, allActivity != nil, pairingConfirmation?.id == id else { return }
        send("monitor_confirm_pairing", ["id": id])
    }

    func acceptEarlierMonitor(_ installation: String) {
        guard monitor == nil, allActivity != nil, pairedMonitor == installation else { return }
        send("monitor_accept_paired", [:], accepting: installation, showWords: nil)
    }

    func showEnrollmentWords(vault: String, present: @escaping @MainActor (RecoveryBackup) -> Void) {
        send("monitor_enrollment_words", ["vault": vault], accepting: nil, showWords: present)
    }

    func showLocalEnrollmentWords(
        vault: String, presentation: UUID, present: @escaping @MainActor (RecoveryBackup) -> Void
    ) {
        guard addAgentPresentation == presentation else { return }
        send("local_enrollment_words", ["vault": vault], accepting: nil, showWords: present)
    }

    func lockRecovery() {
        recoveryProof = nil
        recoveryContext &+= 1
    }

    func clearExecutableUpdate() {
        executableUpdate = nil
        executableUpdateAutomatic = nil
    }

    private func send(
        _ action: String, _ fields: [String: String],
        accepting installation: String?,
        showWords: (@MainActor (RecoveryBackup) -> Void)?
    ) {
        let local = action.hasPrefix("local_enrollment_")
        guard action == "snapshot" || action.hasPrefix("monitor_") || (local && !usesProtectedLaunch), !isBusy,
              let connection else { return }
        var request = fields
        request["action"] = action
        let arguments = request
        let selection = fields.filter { $0.key == "name" || $0.key == "monitor" }
        isBusy = true
        actionVersion &+= 1
        if local { localEnrollmentError = nil } else { error = nil }
        notices = []
        enrollmentCopy = nil
        if action != "snapshot" { lockRecovery() }
        let recoveryContextAtRequest = recoveryContext
        let presentationAtRequest = addAgentPresentation
        Task {
            defer { startPendingAddAgent() }
            do {
                let reply = try await connection.exchange(arguments)
                guard self.connection === connection else { return }
                if local {
                    guard presentationAtRequest == addAgentPresentation else {
                        isBusy = false
                        return
                    }
                    let words = applyLocalEnrollmentReply(reply, action: action)
                    isBusy = false
                    if let words { showWords?(words) }
                    return
                }
                let applied = applyReply(reply, action: action, fields: selection, accepting: installation)
                isBusy = false
                if (applied || monitorError != nil)
                    && (action == "monitor_enrollment_allow" || action == "monitor_enrollment_copy") {
                    queueEnrollmentCopy(reply.enrollmentCopy, for: presentationAtRequest)
                }
                guard applied else {
                    if monitorError != nil && action != "snapshot" && action != "monitor_watch_all" {
                        error = reply.error
                        notices = reply.messages
                    }
                    return
                }
                error = reply.error
                notices = reply.messages
                if reply.error == nil {
                    if action != "snapshot", !action.hasPrefix("monitor_local_recovery_"),
                       recoveryContext == recoveryContextAtRequest {
                        recoveryProof = reply.recoveryProof
                    }
                    if action == "monitor_enrollment_words", presentationAtRequest == addAgentPresentation,
                       let words = reply.enrollmentWords { showWords?(words) }
                }
            } catch {
                guard self.connection === connection else { return }
                endSelection("The local monitor session ended. Reconnect to continue verifying activity.")
            }
        }
    }

    func retryMonitor() {
        if isOpen {
            refresh()
        } else {
            start()
        }
    }

    func followSession() async {
        while !Task.isCancelled && isOpen {
            do {
                try await Task.sleep(for: .seconds(2))
            } catch {
                return
            }
            if !Task.isCancelled { refresh() }
        }
    }

    private func refresh() {
        guard !isBusy, !refreshing, let connection else { return }
        refreshing = true
        let version = actionVersion
        Task {
            let reply = try? await connection.exchange(["action": "snapshot"])
            guard self.connection === connection else { return }
            refreshing = false
            guard actionVersion == version else { return }
            guard let reply else {
                endSelection("The local monitor session ended. Reconnect to continue verifying activity.")
                return
            }
            applyBackgroundSnapshot(reply)
        }
    }

    func applyBackgroundSnapshot(_ reply: WalletReply) {
        _ = applyReply(reply, action: "snapshot")
        if addAgentPresentation != nil, localEnrollment?.stage == .registered,
           reply.localEnrollment?.stage == .registered {
            localEnrollment = reply.localEnrollment
        }
    }

    func applyLocalEnrollmentReply(_ reply: WalletReply, action: String) -> RecoveryBackup? {
        guard !usesProtectedLaunch, action.hasPrefix("local_enrollment_") else { return nil }
        guard reply.wallet == nil, reply.backup == nil else {
            localEnrollmentError = "The local client received a reply from a different wallet operation."
            return nil
        }
        localEnrollment = reply.localEnrollment
        localEnrollmentError = reply.error
        guard reply.error == nil, action == "local_enrollment_words" else { return nil }
        return reply.localEnrollmentWords
    }

    @discardableResult
    func applyReply(
        _ reply: WalletReply, action: String, fields: [String: String] = [:], accepting installation: String? = nil
    ) -> Bool {
        guard reply.wallet == nil, reply.backup == nil else {
            endSelection("The monitor received a reply from a wallet operation.")
            return false
        }
        guard let activity = reply.allActivity else {
            monitorError = reply.error ?? "Could not load the monitor activity."
            unavailableMonitor = monitor?.name ?? unavailableMonitor
            monitor = nil
            hiddenMonitors = []
            allActivity = nil
            pairingConfirmation = nil
            pairedMonitor = nil
            pairingStatus = nil
            lockRecovery()
            clearExecutableUpdate()
            protectedEnrollment = reply.protectedEnrollment
            if let pending = reply.enrollment, pending.stage != .ready { enrollment = pending }
            return false
        }
        guard acceptsSelection(in: reply, action: action, fields: fields, installation: installation) else {
            endSelection("The monitor selection could not be confirmed. Reconnect to verify the account.")
            return false
        }
        unavailableMonitor = nil
        monitorError = nil
        if monitor != nil && reply.monitor == nil { lockRecovery() }
        if monitor?.name != reply.monitor?.name { clearExecutableUpdate() }
        switch action {
        case "monitor_update_open", "monitor_update_stage":
            executableUpdate = reply.error == nil && reply.monitor != nil ? reply.executableUpdate : nil
            executableUpdateAutomatic = reply.executableUpdateAutomatic
        case "monitor_update_approve":
            if reply.error == nil, reply.monitor != nil { executableUpdate = reply.executableUpdate }
            if let automatic = reply.executableUpdateAutomatic { executableUpdateAutomatic = automatic }
        default: break
        }
        monitor = reply.monitor
        hiddenMonitors = reply.hiddenMonitors ?? []
        allActivity = activity
        enrollment = reply.enrollment
        protectedEnrollment = reply.protectedEnrollment
        names = reply.names
        pairingConfirmation = reply.pairingConfirmation
        pairedMonitor = reply.pairedMonitor
        pairingStatus = reply.pairingStatus
        return true
    }

    private func acceptsSelection(
        in reply: WalletReply, action: String, fields: [String: String], installation: String?
    ) -> Bool {
        let previous = monitor?.name ?? unavailableMonitor
        let selected = reply.monitor?.name
        if reply.error == nil {
            switch action {
            case "monitor_close": return selected == nil
            case "monitor_remove":
                guard let name = fields["name"], previous == name else { return false }
                return selected == nil && isHidden(name, in: reply)
            case "monitor_show":
                guard let name = fields["name"] else { return false }
                return previous == selected
                    && reply.allActivity?.accounts.filter { $0.id == name }.count == 1
                    && reply.hiddenMonitors?.contains { $0.id == name } == false
            case "monitor_open": return selected != nil && selected == fields["name"]
            case "monitor_enroll": return previous == nil && selected != nil && selected == fields["name"]
            case "monitor_local_recovery_verify", "monitor_local_recovery_restore":
                guard let name = fields["monitor"] else { return false }
                return previous == name && selected == name && reply.monitor?.localWallet == true
            case "monitor_retire":
                guard let name = fields["monitor"] else { return false }
                return previous == name && selected == name
                    && reply.monitor?.retirement == .retired && reply.monitor?.localWallet == true
            case "monitor_accept_paired":
                return previous == nil && selected != nil && installation != nil
                    && reply.monitor?.runnerName == installation
            default: break
            }
        }
        if previous == selected { return true }
        if action == "snapshot", selected == nil, let previous, isHidden(previous, in: reply) {
            return true
        }
        // Rust selects a newly verified enrollment when the pending activation completes.
        guard reply.error == nil, let ready = reply.enrollment, ready.stage == .ready,
              let selected, let opened = reply.monitor, ready.monitorId == selected,
              opened.title == ready.name, opened.network == ready.network else { return false }
        if action == "monitor_watch_all" && previous == nil { return true }
        guard action == "snapshot" || action.hasPrefix("monitor_enrollment_"),
              let pending = enrollment, pending.stage == .reply || pending.stage == .checkingChain else { return false }
        return pending.name == ready.name && pending.network == ready.network
    }

    private func isHidden(_ name: String, in reply: WalletReply) -> Bool {
        reply.hiddenMonitors?.contains { $0.id == name } == true
            && reply.allActivity?.accounts.contains { $0.id == name } == false
    }

    func stop() {
        reopenRequested = false
        inheritedStart?.cancel()
        try? connection?.requests.close()
        if usesProtectedLaunch && inheritedUsed {
            try? FileHandle.standardInput.close()
            try? FileHandle.standardOutput.close()
        }
        connection = nil
        names = []
        monitor = nil
        hiddenMonitors = []
        monitorError = nil
        allActivity = nil
        enrollment = nil
        localEnrollment = nil
        localEnrollmentError = nil
        addAgentPresentation = nil
        pendingAddAgentStart = nil
        protectedEnrollment = nil
        enrollmentCopy = nil
        pairingConfirmation = nil
        pairedMonitor = nil
        pairingStatus = nil
        lockRecovery()
        clearExecutableUpdate()
        isBusy = false
        refreshing = false
        unavailableMonitor = nil
    }

    private func endSelection(_ detail: String) {
        stop()
        error = detail
    }

    private func didExit(_ process: Process) {
        guard child === process else { return }
        if isOpen { error = "The local monitor session ended. Reconnect to continue verifying activity." }
        let reopen = reopenRequested
        child = nil
        stop()
        if reopen { start() }
    }
}

struct WalletAppProcess {
    let process: Process
    let connection: WalletConnection

    enum LaunchError: Error { case missingExecutable, pipeUnavailable, protectedLaunchRefused }
    enum Mode: String { case wallet = "--app-session", recovery = "--recovery-session" }

    static func adopt(
        executable: URL?, requests: FileHandle = .standardOutput, replies: FileHandle = .standardInput
    ) async throws -> WalletConnection {
        do {
            try await verifyInheritedLaunch(executable: executable, requests: requests, replies: replies)
            guard fcntl(requests.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
                throw LaunchError.pipeUnavailable
            }
            let connection = WalletConnection(requests: requests, replies: replies)
            try await connection.confirmProtectedLaunch()
            return connection
        } catch {
            try? requests.close()
            try? replies.close()
            throw error
        }
    }

    private static func verifyInheritedLaunch(
        executable: URL?, requests: FileHandle, replies: FileHandle
    ) async throws {
        guard let executable else { throw LaunchError.missingExecutable }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["setup", "protected-presentation-check"]
        process.standardInput = replies
        process.standardOutput = requests
        process.standardError = FileHandle.nullDevice
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            process.terminationHandler = { child in
                if child.terminationStatus == 0 {
                    done.resume()
                } else {
                    done.resume(throwing: LaunchError.protectedLaunchRefused)
                }
            }
            do { try process.run() } catch { done.resume(throwing: error) }
        }
    }

    static func start(
        executable: URL?, directory: URL?, mode: Mode = .wallet,
        terminated: (@Sendable (Process) -> Void)? = nil
    ) throws -> Self {
        guard let executable else { throw LaunchError.missingExecutable }
        let input = Pipe()
        let output = Pipe()
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            throw LaunchError.pipeUnavailable
        }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["setup", "wallet", mode.rawValue]
        if let directory { process.arguments? += ["--directory", directory.path] }
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = terminated
        try process.run()
        return Self(process: process, connection: WalletConnection(
            requests: input.fileHandleForWriting, replies: output.fileHandleForReading
        ))
    }
}

actor WalletConnection {
    let requests: FileHandle
    private let replies: FileHandle

    init(requests: FileHandle, replies: FileHandle) {
        self.requests = requests
        self.replies = replies
    }

    func close() {
        try? requests.close()
        try? replies.close()
    }

    private enum FrameError: Error {
        case invalidSize
        case closed
        case launchRefused
    }

    func exchange(_ fields: [String: String]) throws -> WalletReply {
        try JSONDecoder().decode(WalletReply.self, from: request(fields))
    }

    func confirmProtectedLaunch(timeout: Duration = .seconds(10)) throws {
        let frame = try request(
            ["action": "protected_launch_check"], deadline: .now + timeout
        )
        let reply = try JSONDecoder().decode(WalletReply.self, from: frame)
        guard reply.error == nil, reply.protectedLaunch == true else { throw FrameError.launchRefused }
    }

    func recovery(_ fields: [String: String]) throws -> OwnerRecoveryReply {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(OwnerRecoveryReply.self, from: request(fields))
    }

    private func request(_ fields: [String: String], deadline: ContinuousClock.Instant? = nil) throws -> Data {
        let body = try JSONEncoder().encode(fields)
        guard (1...16_384).contains(body.count) else { throw FrameError.invalidSize }
        let length = UInt32(body.count)
        var frame = Data((0..<4).map { UInt8(truncatingIfNeeded: length >> (8 * $0)) })
        frame.append(body)
        try requests.write(contentsOf: frame)
        let prefix = try read(4, deadline: deadline)
        let size = prefix.enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) }
        guard (1...131_072).contains(size) else { throw FrameError.invalidSize }
        return try read(size, deadline: deadline)
    }

    private func read(_ count: Int, deadline: ContinuousClock.Instant?) throws -> Data {
        if let deadline { return try readBeforeDeadline(count, deadline: deadline) }
        var data = Data()
        while data.count < count {
            guard let next = try replies.read(upToCount: count - data.count), !next.isEmpty else {
                throw FrameError.closed
            }
            data.append(next)
        }
        return data
    }

    private func readBeforeDeadline(_ count: Int, deadline: ContinuousClock.Instant) throws -> Data {
        var data = Data(count: count)
        var offset = 0
        while offset < count {
            let remaining = ContinuousClock.now.duration(to: deadline)
            guard remaining > .zero else { throw FrameError.launchRefused }
            let parts = remaining.components
            let milliseconds = Int32(parts.seconds * 1_000 + parts.attoseconds / 1_000_000_000_000_000 + 1)
            var descriptor = pollfd(fd: replies.fileDescriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&descriptor, 1, milliseconds)
            if ready == -1 && errno == EINTR { continue }
            guard ready > 0 && descriptor.revents & Int16(POLLIN) != 0 else {
                throw FrameError.launchRefused
            }

            // Read only the available bytes so a partial frame returns to the deadline check.
            let received = try data.withUnsafeMutableBytes { buffer in
                guard let start = buffer.baseAddress else { throw FrameError.closed }
                // SAFETY: The borrow keeps the buffer alive and offset is below its byte count.
                let received = Darwin.read(descriptor.fd, start.advanced(by: offset), buffer.count - offset)
                if received == -1 && errno != EINTR {
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                return received
            }
            if received == -1 { continue }
            guard received > 0 else { throw FrameError.closed }
            offset += received
        }
        return data
    }
}
