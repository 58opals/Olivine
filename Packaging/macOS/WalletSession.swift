import Darwin
import Foundation
import Observation

private struct WalletReply: Decodable {
    let names: [String]
    let messages: [String]
    let wallet: WalletOverview?
    let payment: WalletPayment?
    let error: String?
    let backup: RecoveryBackup?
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
    private(set) var payment: WalletPayment?
    private(set) var notices: [String] = []
    private(set) var error: String?
    private(set) var isBusy = false
    var backup: RecoveryBackup?
    var isOpen: Bool { connection != nil }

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
        Task {
            do {
                let reply = try await connection.exchange(arguments)
                guard self.child === child, isOpen else { return }
                let deselected = reply.error == nil && (action == "lock" || action == "close")
                if wallet != nil && reply.wallet == nil && !deselected {
                    endSelection(reply.error)
                    return
                }
                names = reply.names
                wallet = reply.wallet
                payment = reply.payment
                notices = reply.messages
                error = reply.error
                backup = reply.backup
                isBusy = false
            } catch {
                guard self.child === child, isOpen else { return }
                stop()
                self.error = "The local wallet connection ended. Reopen the wallet to check any interrupted payment."
            }
        }
    }

    func followSelectedWallet() async {
        guard let name = wallet?.name else { return }
        while !Task.isCancelled && wallet?.name == name {
            do {
                try await Task.sleep(for: .seconds(2))
            } catch {
                return
            }
            if wallet?.name == name { refresh() }
        }
    }

    private func refresh() {
        guard !isBusy, !refreshing, let child, let connection, let name = wallet?.name else {
            return
        }
        refreshing = true
        let version = actionVersion
        Task {
            let reply = try? await connection.exchange(["action": "snapshot"])
            guard self.child === child, isOpen else { return }
            refreshing = false
            guard actionVersion == version, let reply else { return }
            guard let updated = reply.wallet, updated.name == name else {
                endSelection(reply.error)
                return
            }
            wallet = updated
            payment = reply.payment
        }
    }

    func stop() {
        reopenRequested = false
        try? connection?.requests.close()
        connection = nil
        wallet = nil
        payment = nil
        backup = nil
        isBusy = false
        refreshing = false
    }

    private func endSelection(_ detail: String?) {
        stop()
        error = detail ?? "The selected wallet is unavailable. Reopen it to confirm its identity."
    }

    private func didExit(_ process: Process) {
        guard child === process else { return }
        if isOpen {
            error = "The local wallet connection ended. Reopen the wallet to check any interrupted payment."
        }
        let reopen = reopenRequested
        child = nil
        stop()
        if reopen { start() }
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
