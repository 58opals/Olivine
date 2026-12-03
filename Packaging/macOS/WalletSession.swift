import Darwin
import Foundation
import Observation

struct WalletReply: Decodable {
    let names: [String]
    let messages: [String]
    let wallet: WalletOverview?
    let payment: WalletPayment?
    let error: String?
    let backup: RecoveryBackup?
    let monitors: [String]?
    let pairingConfirmation: PairingConfirmation?
    let pairedMonitor: String?
    let pairingStatus: String?
    let monitor: MonitorOverview?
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
    let spendable: UInt64?
    let lastVerified: Bool
    let historyComplete: Bool
    let receiveAddress: String?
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
    let runnerName: String
    let network: String
    let path: String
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

struct WalletPayment: Decodable {
    let ticket: String
    let canPrepare: Bool
    let canReview: Bool
    let canResume: Bool
    let canClear: Bool
    let recipient: String?
    let amount: UInt64?
    let fee: UInt64?
    let total: UInt64?
    let change: UInt64?
    let maxFee: UInt64?
    let operationId: String?
    let digest: String?
    let state: String?
    let transactionId: String?
    let notices: [String]?

    var reviewFields: [String: String]? {
        guard canReview, let operationId, let digest, let recipient, let amount, let fee else { return nil }
        return [
            "send_ticket": ticket, "operation_id": operationId, "preview_digest": digest,
            "recipient": recipient, "amount_sat": String(amount), "fee_sat": String(fee)
        ]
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
    private(set) var wallet: WalletOverview?
    private(set) var monitors: [String] = []
    private(set) var pairingConfirmation: PairingConfirmation?
    private(set) var pairedMonitor: String?
    private(set) var pairingStatus: String?
    private(set) var monitor: MonitorOverview?
    private(set) var payment: WalletPayment?
    private(set) var notices: [String] = []
    private(set) var error: String?
    private(set) var isBusy = false
    var backup: RecoveryBackup?
    var recoveryProof: String?
    var isOpen: Bool { connection != nil }

    enum Selection: Equatable {
        case wallet(String)
        case monitor(String)
    }

    var selection: Selection? {
        if let wallet { return .wallet(wallet.name) }
        if let monitor { return .monitor(monitor.name) }
        return nil
    }

    private let executable: URL?
    private let directory: URL?
    @ObservationIgnored private var child: Process?
    private var connection: WalletConnection?
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private var actionVersion = 0
    @ObservationIgnored private var reopenRequested = false

    init(executable: URL? = Bundle.main.url(forAuxiliaryExecutable: "olivine"), directory: URL? = nil) {
        self.executable = executable
        self.directory = directory
    }

    func start() {
        if child != nil {
            if !isOpen { reopenRequested = true }
            return
        }
        guard let executable else {
            error = "The Olivine wallet executable is missing."
            return
        }
        let input = Pipe()
        let output = Pipe()
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            error = "Could not prepare the local wallet connection."
            return
        }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["setup", "wallet", "--app-session"]
        if let directory {
            process.arguments? += ["--directory", directory.path]
        }
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] finished in
            Task { @MainActor in
                self?.didExit(finished)
            }
        }
        do {
            try process.run()
        } catch {
            self.error = "Could not start the local wallet."
            return
        }
        child = process
        connection = WalletConnection(requests: input.fileHandleForWriting, replies: output.fileHandleForReading)
        send("snapshot")
    }

    func send(_ action: String, _ fields: [String: String] = [:]) {
        guard !isBusy, let child, let connection else { return }
        var request = fields
        request["action"] = action
        let arguments = request
        isBusy = true
        actionVersion &+= 1
        error = nil
        notices = []
        backup = nil
        if action != "snapshot" { recoveryProof = nil }
        Task {
            do {
                let reply = try await connection.exchange(arguments)
                guard self.child === child, isOpen else { return }
                let deselected = reply.error == nil && ["lock", "close", "monitor_close"].contains(action)
                if let selection, selection != reply.selection && !deselected {
                    endSelection(reply.error)
                    return
                }
                names = reply.names
                wallet = reply.wallet
                monitors = reply.monitors ?? []
                pairingConfirmation = reply.pairingConfirmation
                pairedMonitor = reply.pairedMonitor
                pairingStatus = reply.pairingStatus
                monitor = reply.monitor
                payment = reply.payment
                notices = reply.messages
                error = reply.error
                backup = reply.backup
                if action != "snapshot" { recoveryProof = reply.recoveryProof }
                isBusy = false
            } catch {
                guard self.child === child, isOpen else { return }
                let detail = connectionError
                stop()
                self.error = detail
            }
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
        guard !isBusy, !refreshing, let child, let connection else {
            return
        }
        let selected = selection
        refreshing = true
        let version = actionVersion
        Task {
            let reply = try? await connection.exchange(["action": "snapshot"])
            guard self.child === child, isOpen else { return }
            refreshing = false
            guard actionVersion == version else { return }
            guard let reply else {
                pairingConfirmation = nil
                pairingStatus = nil
                if monitor != nil { endSelection(connectionError) }
                return
            }
            guard reply.selection == selected else {
                endSelection(reply.error)
                return
            }
            wallet = reply.wallet
            monitor = reply.monitor
            names = reply.names
            monitors = reply.monitors ?? []
            pairingConfirmation = reply.pairingConfirmation
            pairedMonitor = reply.pairedMonitor
            pairingStatus = reply.pairingStatus
            payment = reply.payment
        }
    }

    func stop() {
        reopenRequested = false
        try? connection?.requests.close()
        connection = nil
        wallet = nil
        monitor = nil
        pairingConfirmation = nil
        pairedMonitor = nil
        pairingStatus = nil
        payment = nil
        backup = nil
        recoveryProof = nil
        isBusy = false
        refreshing = false
    }

    private func endSelection(_ detail: String?) {
        let unavailable = monitor != nil
            ? "The selected monitor is unavailable. Reopen it to confirm its identity."
            : "The selected wallet is unavailable. Reopen it to confirm its identity."
        stop()
        error = detail ?? unavailable
    }

    private var connectionError: String {
        monitor != nil
            ? "The local monitor session ended. Reopen the monitor to continue verifying activity."
            : "The local wallet connection ended. Reopen the wallet to check any interrupted payment."
    }

    private func didExit(_ process: Process) {
        guard child === process else { return }
        if isOpen {
            error = connectionError
        }
        let reopen = reopenRequested
        child = nil
        stop()
        if reopen { start() }
    }
}

private extension WalletReply {
    var selection: WalletSession.Selection? {
        if let wallet { return .wallet(wallet.name) }
        if let monitor { return .monitor(monitor.name) }
        return nil
    }
}

private actor WalletConnection {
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
