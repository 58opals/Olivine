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
    let allActivity: AllMonitorActivity?
    let enrollment: AgentEnrollment?
    let enrollmentCopy: String?
    let enrollmentWords: RecoveryBackup?
    let recoveryProof: String?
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

        var chatReviewLabel: String { review?.label ?? "Unavailable" }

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

struct AgentEnrollment: Decodable {
    enum Stage: String, Decodable {
        case wallet, recovery, access, reply, checkingChain, ready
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
    private(set) var allActivity: AllMonitorActivity?
    private(set) var enrollment: AgentEnrollment?
    var enrollmentCopy: String?
    private(set) var notices: [String] = []
    private(set) var error: String?
    private(set) var monitorError: String?
    private(set) var isBusy = false
    var recoveryProof: String?
    var isOpen: Bool { connection != nil }

    private let executable: URL?
    private let directory: URL?
    @ObservationIgnored private var child: Process?
    private var connection: WalletConnection?
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private var actionVersion = 0
    @ObservationIgnored private var recoveryContext = 0
    @ObservationIgnored private var reopenRequested = false
    @ObservationIgnored private var unavailableMonitor: String?

    init(executable: URL? = Bundle.main.url(forAuxiliaryExecutable: "olivine"), directory: URL? = nil) {
        self.executable = executable
        self.directory = directory
    }

    var ownerAccess: OwnerWalletAccess { OwnerWalletAccess(executable: executable, directory: directory) }

    func start() {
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

    func send(_ action: String, _ fields: [String: String] = [:]) {
        send(action, fields, accepting: nil, showWords: nil)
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

    func lockRecovery() {
        recoveryProof = nil
        recoveryContext &+= 1
    }

    private func send(
        _ action: String, _ fields: [String: String],
        accepting installation: String?,
        showWords: (@MainActor (RecoveryBackup) -> Void)?
    ) {
        guard action == "snapshot" || action.hasPrefix("monitor_"), !isBusy,
              let child, let connection else { return }
        var request = fields
        request["action"] = action
        let arguments = request
        isBusy = true
        actionVersion &+= 1
        error = nil
        notices = []
        enrollmentCopy = nil
        if action != "snapshot" { lockRecovery() }
        let recoveryContextAtRequest = recoveryContext
        Task {
            do {
                let reply = try await connection.exchange(arguments)
                guard self.child === child, isOpen else { return }
                let applied = applyReply(reply, action: action, fields: fields, accepting: installation)
                isBusy = false
                if (applied || monitorError != nil)
                    && (action == "monitor_enrollment_allow" || action == "monitor_enrollment_copy") {
                    enrollmentCopy = reply.enrollmentCopy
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
                    if action != "snapshot", recoveryContext == recoveryContextAtRequest {
                        recoveryProof = reply.recoveryProof
                    }
                    if action == "monitor_enrollment_words", let words = reply.enrollmentWords { showWords?(words) }
                }
            } catch {
                guard self.child === child, isOpen else { return }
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
        guard !isBusy, !refreshing, let child, let connection else { return }
        refreshing = true
        let version = actionVersion
        Task {
            let reply = try? await connection.exchange(["action": "snapshot"])
            guard self.child === child, isOpen else { return }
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
            allActivity = nil
            pairingConfirmation = nil
            pairedMonitor = nil
            pairingStatus = nil
            lockRecovery()
            if let pending = reply.enrollment, pending.stage != .ready { enrollment = pending }
            return false
        }
        guard acceptsSelection(in: reply, action: action, fields: fields, installation: installation) else {
            endSelection("The monitor selection could not be confirmed. Reconnect to verify the account.")
            return false
        }
        unavailableMonitor = nil
        monitorError = nil
        monitor = reply.monitor
        allActivity = activity
        enrollment = reply.enrollment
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
            case "monitor_open": return selected != nil && selected == fields["name"]
            case "monitor_enroll": return previous == nil && selected != nil && selected == fields["name"]
            case "monitor_accept_paired":
                return previous == nil && selected != nil && installation != nil
                    && reply.monitor?.runnerName == installation
            default: break
            }
        }
        if previous == selected { return true }
        // Rust selects a newly verified enrollment when the pending activation completes.
        guard reply.error == nil, let ready = reply.enrollment, ready.stage == .ready,
              let selected, let opened = reply.monitor, ready.monitorId == selected,
              opened.title == ready.name, opened.network == ready.network else { return false }
        if action == "monitor_watch_all" && previous == nil { return true }
        guard action == "snapshot" || action.hasPrefix("monitor_enrollment_"),
              let pending = enrollment, pending.stage == .reply || pending.stage == .checkingChain else { return false }
        return pending.name == ready.name && pending.network == ready.network
    }

    func stop() {
        reopenRequested = false
        try? connection?.requests.close()
        connection = nil
        names = []
        monitor = nil
        monitorError = nil
        allActivity = nil
        enrollment = nil
        enrollmentCopy = nil
        pairingConfirmation = nil
        pairedMonitor = nil
        pairingStatus = nil
        lockRecovery()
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

    enum LaunchError: Error { case missingExecutable, pipeUnavailable }

    static func start(
        executable: URL?, directory: URL?, terminated: (@Sendable (Process) -> Void)? = nil
    ) throws -> Self {
        guard let executable else { throw LaunchError.missingExecutable }
        let input = Pipe()
        let output = Pipe()
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            throw LaunchError.pipeUnavailable
        }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["setup", "wallet", "--app-session"]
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

    private enum FrameError: Error {
        case invalidSize
        case closed
    }

    func exchange(_ fields: [String: String]) throws -> WalletReply {
        let body = try JSONEncoder().encode(fields)
        guard (1...16_384).contains(body.count) else { throw FrameError.invalidSize }
        let length = UInt32(body.count)
        var frame = Data((0..<4).map { UInt8(truncatingIfNeeded: length >> (8 * $0)) })
        frame.append(body)
        try requests.write(contentsOf: frame)
        let prefix = try read(4)
        let size = prefix.enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) }
        guard (1...131_072).contains(size) else { throw FrameError.invalidSize }
        return try JSONDecoder().decode(WalletReply.self, from: read(size))
    }

    private func read(_ count: Int) throws -> Data {
        var data = Data()
        while data.count < count {
            guard let next = try replies.read(upToCount: count - data.count), !next.isEmpty else {
                throw FrameError.closed
            }
            data.append(next)
        }
        return data
    }
}
