import Foundation
import Testing
@testable import OlivineApp

private let walletName = "offline-fixture"

@Test
func recoveryRevealRequiresANewRequestAfterLosingActivity() {
    var reveal = RecoveryReveal()
    let display = RecoveryBackup(words: "display-only", network: "chipnet", path: "fixture", seedPassphrase: false)
    let shown = reveal.begin()
    reveal.finish(display, for: shown, active: true)
    #expect(reveal.backup != nil)
    reveal.clear()
    #expect(reveal.backup == nil)

    let inactive = reveal.begin()
    reveal.finish(display, for: inactive, active: false)
    reveal.finish(display, for: inactive, active: true)
    #expect(reveal.backup == nil)

    let pending = reveal.begin()
    reveal.clear()
    reveal.finish(display, for: pending, active: true)
    #expect(reveal.backup == nil)
    let fresh = reveal.begin()
    reveal.finish(display, for: pending, active: true)
    #expect(reveal.backup == nil)
    reveal.finish(display, for: fresh, active: true)
    reveal.finish(nil, for: pending, active: true)
    #expect(reveal.backup != nil)
}

@Test
func passphraseConfirmationUsesExactTextBytesAndPreservesMonitorHexInput() {
    let composed = String(repeating: "é", count: 8)
    let decomposed = String(repeating: "e\u{301}", count: 8)
    #expect(PassphraseConfirmation(composed, composed) == .ready)
    #expect(PassphraseConfirmation(composed, decomposed) == .mismatch)
    #expect(PassphraseConfirmation(composed, "") == .incomplete)
    #expect(PassphraseConfirmation("", "") == .incomplete)
    #expect(PassphraseConfirmation.recoveryVault(composed, decomposed, format: "single-line") == .mismatch)
    let hex = String(repeating: "a1", count: 16)
    #expect(PassphraseConfirmation.recoveryVault(hex, hex.uppercased(), format: "raw-hex") == .ready)
    #expect(PassphraseConfirmation.recoveryVault(hex, "", format: "raw-hex") == .incomplete)
}

@Test(arguments: [
    (OwnerWalletRequest.Purpose.status, ["open", "lock"]),
    (.backup, ["open", "backup", "lock"]),
    (.connect, ["open", "connect-public", "lock"]),
    (.restore, ["restore", "lock"]),
    (.pair, ["pair", "lock"]),
])
func protectedOperationsUseOnlyTheirScopedFramesAndLock(
    purpose: OwnerWalletRequest.Purpose, expectedActions: [String]
) async throws {
    var fields = ["name": walletName, "vault": "inert-input", "vault-format": "raw-hex"]
    if purpose == .restore { fields["network"] = "mainnet" }
    let request = OwnerWalletRequest(purpose: purpose, fields: fields)
    let opened = try ownerReply(
        name: walletName, restricted: purpose == .restore, messages: ["Saved local state"], pendingState: "Prepared payment"
    )
    let backup = try ownerReply(name: walletName, backup: true)
    let locked = try ownerReply()
    let script = WalletReplyScript(expectedActions.map { action in
        switch action {
        case "lock": locked
        case "backup": backup
        default: opened
        }
    })

    var outcome = try await OwnerWalletAccess.perform(request) { try await script.exchange($0) }
    let sent = await script.requests
    #expect(sent.compactMap { $0["action"] } == expectedActions)
    #expect(sent.first?["name"] == walletName)
    #expect(sent.last == ["action": "lock"])
    if purpose == .backup || purpose == .connect {
        #expect(sent[1]["vault"] == "inert-input")
        #expect(sent[1]["vault-format"] == "raw-hex")
        #expect(sent[1]["name"] == nil)
    }
    #expect(outcome.wallet.restricted == (purpose == .restore))
    #expect(outcome.wallet.name == walletName)
    let receivedBackup = outcome.takeBackup() != nil
    #expect(receivedBackup == (purpose == .backup))
    #expect(outcome.backup == nil)
    if purpose == .status { #expect(outcome.pendingOperation == "Prepared payment") }
}

@Test(arguments: [true, false])
func anUnrestrictedRestoreOrWrongWalletIsNeverPresented(wrongWallet: Bool) async throws {
    let changed = try ownerReply(name: wrongWallet ? "another-wallet" : walletName)
    let script = WalletReplyScript([changed, try ownerReply()])
    let request = OwnerWalletRequest(purpose: wrongWallet ? .backup : .restore, fields: ["name": walletName, "network": "mainnet"])
    do {
        _ = try await OwnerWalletAccess.perform(request) { try await script.exchange($0) }
        Issue.record("An unexpected wallet was presented.")
    } catch OwnerWalletAccess.Failure.identity {
        #expect(await script.requests.compactMap { $0["action"] } == [wrongWallet ? "open" : "restore", "lock"])
    }
}

@Test
func aRestoreReplyForTheWrongNetworkOnlyTriggersCleanup() async throws {
    let script = WalletReplyScript([try ownerReply(name: walletName, restricted: true), try ownerReply()])
    let request = OwnerWalletRequest(purpose: .restore, fields: ["name": walletName, "network": "chipnet"])
    do {
        _ = try await OwnerWalletAccess.perform(request) { try await script.exchange($0) }
        Issue.record("The restored wallet was presented for a different network.")
    } catch OwnerWalletAccess.Failure.identity {
        #expect(await script.requests.compactMap { $0["action"] } == ["restore", "lock"])
        #expect(await script.requests.first?["network"] == "chipnet")
    }
}

@Test
func noRecoveryWordsAreReturnedWithoutLockConfirmation() async throws {
    let script = WalletReplyScript([
        try ownerReply(name: walletName), try ownerReply(name: walletName, backup: true),
        try ownerReply(name: walletName, error: "Could not lock this wallet.")
    ])
    let request = OwnerWalletRequest(purpose: .backup, fields: ["name": walletName])
    do {
        _ = try await OwnerWalletAccess.perform(request) { try await script.exchange($0) }
        Issue.record("A secret was returned before locking.")
    } catch OwnerWalletAccess.Failure.lockUnconfirmed {
        #expect(await script.requests.compactMap { $0["action"] } == ["open", "backup", "lock"])
    }
}

@Test
func aRejectedOpenStillRequestsLockAndKeepsTheRustError() async throws {
    let script = WalletReplyScript([try ownerReply(error: "Could not verify the vault."), try ownerReply()])
    do {
        _ = try await OwnerWalletAccess.perform(OwnerWalletRequest(purpose: .status, fields: ["name": walletName])) {
            try await script.exchange($0)
        }
        Issue.record("A rejected open returned a result.")
    } catch OwnerWalletAccess.Failure.rejected(let reason) {
        #expect(reason == "Could not verify the vault.")
        #expect(await script.requests.compactMap { $0["action"] } == ["open", "lock"])
    }
}

@Test
func dismissingDuringOpenLocksBeforeTheTaskReturns() async throws {
    let peer = DelayedOpen(opened: try ownerReply(name: walletName), locked: try ownerReply())
    let task = Task {
        try await OwnerWalletAccess.perform(OwnerWalletRequest(purpose: .backup, fields: ["name": walletName])) {
            try await peer.exchange($0)
        }
    }
    await peer.waitForOpen()
    task.cancel()
    await peer.releaseOpen()
    do {
        _ = try await task.value
        Issue.record("A cancelled operation was presented.")
    } catch is CancellationError {
        #expect(await peer.actions == ["open", "lock"])
    }
}

private actor WalletReplyScript {
    private var replies: [WalletReply]
    private(set) var requests: [[String: String]] = []

    init(_ replies: [WalletReply]) { self.replies = replies }

    func exchange(_ fields: [String: String]) throws -> WalletReply {
        requests.append(fields)
        guard !replies.isEmpty else { throw CocoaError(.fileReadCorruptFile) }
        return replies.removeFirst()
    }
}

private actor DelayedOpen {
    let opened: WalletReply
    let locked: WalletReply
    private var receiving: CheckedContinuation<WalletReply, Never>?
    private var waiting: CheckedContinuation<Void, Never>?
    private(set) var actions: [String] = []

    init(opened: WalletReply, locked: WalletReply) {
        self.opened = opened
        self.locked = locked
    }

    func exchange(_ fields: [String: String]) async throws -> WalletReply {
        let action = fields["action"] ?? ""
        actions.append(action)
        switch action {
        case "open":
            return await withCheckedContinuation {
                receiving = $0
                waiting?.resume()
                waiting = nil
            }
        case "lock": return locked
        default: throw CocoaError(.fileReadCorruptFile)
        }
    }

    func waitForOpen() async {
        if receiving != nil { return }
        await withCheckedContinuation { waiting = $0 }
    }

    func releaseOpen() {
        receiving?.resume(returning: opened)
        receiving = nil
    }
}

private func ownerReply(
    name: String? = nil, restricted: Bool = false, messages: [String] = [],
    pendingState: String? = nil, backup: Bool = false, error: String? = nil
) throws -> WalletReply {
    var fields: [String: Any] = ["names": [walletName], "messages": messages]
    fields["error"] = error
    if let name {
        fields["wallet"] = [
            "name": name, "network": "mainnet", "isOffline": true, "canConnectPublic": true,
            "restricted": restricted, "lastVerified": false, "historyComplete": false, "transactions": [],
        ] as [String: Any]
    }
    if let pendingState { fields["payment"] = ["state": pendingState] }
    if backup {
        fields["backup"] = ["words": "[inert]", "network": "mainnet", "path": "m/44'/145'/0'", "seedPassphrase": false]
    }
    return try JSONDecoder().decode(WalletReply.self, from: JSONSerialization.data(withJSONObject: fields))
}
