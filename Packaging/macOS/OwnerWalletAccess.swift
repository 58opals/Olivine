import Foundation

struct OwnerWalletRequest {
    enum Purpose: String, Identifiable {
        case status, backup, connect, restore, pair

        var id: Self { self }

        var title: String {
            switch self {
            case .status: "Check Wallet Status"
            case .backup: "Show Recovery Words"
            case .connect: "Find and Save a BCH Peer"
            case .restore: "Restore Restricted Wallet"
            case .pair: "Pair Earlier Runner Wallet"
            }
        }
    }

    let purpose: Purpose
    let fields: [String: String]

    var name: String { fields["name"] ?? "" }

    var initialFrame: [String: String] {
        var initial = fields
        initial["action"] = purpose == .pair || purpose == .restore ? purpose.rawValue : "open"
        return initial
    }

    var protectedFrame: [String: String]? {
        let action: String
        switch purpose {
        case .backup: action = "backup"
        case .connect: action = "connect-public"
        default: return nil
        }
        return ["action": action, "vault": fields["vault"] ?? "", "vault-format": fields["vault-format"] ?? "single-line"]
    }
}

struct OwnerWalletOutcome {
    let wallet: WalletOverview
    let messages: [String]
    let pendingOperation: String?
    private(set) var backup: RecoveryBackup?

    mutating func takeBackup() -> RecoveryBackup? {
        defer { backup = nil }
        return backup
    }
}

struct OwnerWalletAccess {
    let executable: URL?
    let directory: URL?

    enum Failure: LocalizedError {
        case unavailable
        case rejected(String)
        case identity
        case lockUnconfirmed

        var errorDescription: String? {
            switch self {
            case .unavailable: "Could not open the private wallet catalog."
            case .rejected(let message): message
            case .identity: "The wallet operation returned an unexpected account. Check the named wallet before trying again."
            case .lockUnconfirmed:
                "Olivine could not confirm the wallet locked. Check the named setup with setup status. Use setup stop if the authority is still running."
            }
        }
    }

    func perform(_ request: OwnerWalletRequest) async throws -> OwnerWalletOutcome {
        guard let executable else { throw Failure.unavailable }
        let catalog = try await catalogDirectory(executable: executable)
        try Task.checkCancellation()
        let transport: WalletAppProcess
        do {
            transport = try WalletAppProcess.start(executable: executable, directory: catalog)
        } catch {
            throw Failure.unavailable
        }
        // EOF also lets the Rust session lock its selection if an exchange fails.
        defer { try? transport.connection.requests.close() }
        return try await Self.perform(request) { try await transport.connection.exchange($0) }
    }

    func beginRecovery() async throws -> WalletAppProcess {
        guard let executable else { throw Failure.unavailable }
        let catalog = try await catalogDirectory(executable: executable)
        try Task.checkCancellation()
        do {
            return try WalletAppProcess.start(executable: executable, directory: catalog, mode: .recovery)
        } catch {
            throw Failure.unavailable
        }
    }

    static func perform(
        _ request: OwnerWalletRequest, exchange: ([String: String]) async throws -> WalletReply
    ) async throws -> OwnerWalletOutcome {
        try Task.checkCancellation()
        let outcome: Result<OwnerWalletOutcome, any Error>
        do {
            let opened = try await exchange(request.initialFrame)
            guard opened.backup == nil else { throw Failure.identity }
            let original = try selectedWallet(in: opened, request: request)
            try Task.checkCancellation()
            var final = opened
            var wallet = original
            if let fields = request.protectedFrame {
                if request.purpose == .connect && !original.canConnectPublic {
                    throw Failure.rejected("This wallet already has a connection route or uses a different BCH network.")
                }
                final = try await exchange(fields)
                guard request.purpose == .backup || final.backup == nil else { throw Failure.identity }
                wallet = try selectedWallet(in: final, request: request, network: original.network)
            }
            let backup = request.purpose == .backup ? final.backup : nil
            if request.purpose == .backup && backup?.network != wallet.network {
                throw Failure.rejected("Olivine could not verify the recovery words for this wallet.")
            }
            let messages = request.protectedFrame == nil ? final.messages : opened.messages + final.messages
            outcome = .success(OwnerWalletOutcome(
                wallet: wallet, messages: messages, pendingOperation: final.payment?.summary, backup: backup
            ))
        } catch let failure as Failure {
            outcome = .failure(failure)
        } catch is CancellationError {
            outcome = .failure(CancellationError())
        } catch {
            throw Failure.lockUnconfirmed
        }

        let locked: WalletReply
        do {
            locked = try await exchange(["action": "lock"])
        } catch {
            throw Failure.lockUnconfirmed
        }
        guard locked.error == nil, locked.wallet == nil, locked.monitor == nil,
              locked.backup == nil, locked.enrollmentWords == nil else { throw Failure.lockUnconfirmed }
        try Task.checkCancellation()
        return try outcome.get()
    }

    private static func selectedWallet(
        in reply: WalletReply, request: OwnerWalletRequest, network: String? = nil
    ) throws -> WalletOverview {
        if let error = reply.error { throw Failure.rejected(error) }
        guard let wallet = reply.wallet, reply.monitor == nil, reply.enrollmentWords == nil,
              wallet.name == request.name, network == nil || wallet.network == network,
              request.purpose != .restore || (wallet.restricted && wallet.network == request.fields["network"])
        else { throw Failure.identity }
        return wallet
    }

    private func catalogDirectory(executable: URL) async throws -> URL {
        if let directory { return directory }
        // Let Rust resolve legacy catalogs. An explicit catalog keeps this short-lived
        // wallet pipe separate from the monitor's default delivery worker.
        struct Locations: Decodable {
            let walletDirectory: String
            enum CodingKeys: String, CodingKey { case walletDirectory = "wallet_directory" }
        }
        return try await Task.detached {
            let output = Pipe()
            let process = Process()
            process.executableURL = executable
            process.arguments = ["setup", "paths"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            do {
                try process.run()
                let data = try output.fileHandleForReading.readToEnd() ?? Data()
                process.waitUntilExit()
                guard process.terminationStatus == 0, data.count <= 16_384,
                      let location = try? JSONDecoder().decode(Locations.self, from: data),
                      location.walletDirectory.hasPrefix("/") else { throw Failure.unavailable }
                return URL(fileURLWithPath: location.walletDirectory, isDirectory: true).deletingLastPathComponent()
            } catch {
                throw Failure.unavailable
            }
        }.value
    }
}
