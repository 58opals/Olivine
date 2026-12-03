import Foundation
import Testing
@testable import OlivineApp

@Test(arguments: [
    ("connected", true, "Verified balance", "Connected"),
    ("connected", false, "Verified subtotal", "Connected"),
    ("disconnected", true, "Last verified balance", "Disconnected"),
    ("stale", false, "Last verified subtotal", "Chain data is stale"),
    ("syncing", false, "Last verified subtotal", "Waiting for chain data"),
    ("offline", false, "Last verified subtotal", "Offline"),
    ("unavailable", false, "Last verified subtotal", "Chain data unavailable"),
])
func balanceLabelsDescribeFreshnessAndCoverage(
    status: String, complete: Bool, label: String, statusTitle: String
) throws {
    let reply = try monitorReply(status: status, complete: complete)
    let monitor = try #require(reply.monitor)
    #expect(monitor.balanceTitle == label)
    #expect(monitor.activityStatusTitle == statusTitle)
}

@Test(arguments: [
    ("syncing", false, true, "Last verified balance", "Verifying blocks"),
    ("disconnected", false, true, "Last verified balance", "Disconnected"),
    ("syncing", true, false, "Last verified subtotal", "Verifying blocks"),
])
func balanceUsesItsOwnCoverageDuringBranchChanges(
    status: String, branchComplete: Bool, balanceComplete: Bool, label: String, statusTitle: String
) throws {
    let reply = try monitorReply(status: status, complete: branchComplete, activityJSON: """
        \(verifiedActivityJSON),
        "chainProgress": {
          "selectedTip": {"height":108,"blockHash":"selected-header"},
          "scannedTip": {"height":99,"blockHash":"scanned-block"}
        },
        "lastVerifiedHistoryComplete": \(balanceComplete)
        """)
    let monitor = try #require(reply.monitor)
    let progress = try #require(monitor.chainProgress)
    let transaction = try #require(monitor.transactions.first)

    #expect(progress.selectedTip.height == 108)
    #expect(progress.selectedTip.blockHash == "selected-header")
    #expect(progress.scannedTip?.height == 99)
    #expect(progress.scannedTip?.blockHash == "scanned-block")
    #expect(monitor.height == 104)
    #expect(monitor.blockHash == "balance-block")
    #expect(monitor.confirmed == 6_800)
    #expect(monitor.confirmations(for: transaction) == 1)
    #expect(monitor.historyComplete == branchComplete)
    #expect(monitor.balanceTitle == label)
    #expect(monitor.activityStatusTitle == statusTitle)
}

@Test(arguments: [false, true])
func waitingForChainDataBeforeAHeaderIsSelected(recoveryConfigured: Bool) throws {
    let reply = try monitorReply(
        status: "syncing", complete: false,
        activityJSON: #""transactions": []"#, recoveryConfigured: recoveryConfigured
    )
    let monitor = try #require(reply.monitor)

    #expect(monitor.recoveryConfigured == recoveryConfigured)
    #expect(monitor.chainProgress == nil)
    #expect(monitor.confirmed == nil)
    #expect(monitor.activityStatusTitle == "Waiting for chain data")
}

@Test(arguments: [false, true])
func firstScanProgressHasNoCompletedBalanceOrTransactions(hasScannedBlock: Bool) throws {
    let scannedTip = hasScannedBlock ? #", "scannedTip": {"height":99,"blockHash":"scanned-block"}"# : ""
    let reply = try monitorReply(status: "syncing", complete: false, activityJSON: """
        "chainProgress": {
          "selectedTip": {"height":108,"blockHash":"selected-header"}\(scannedTip)
        },
        "transactions": []
        """)
    let monitor = try #require(reply.monitor)
    let progress = try #require(monitor.chainProgress)

    #expect(progress.selectedTip.height == 108)
    #expect(progress.scannedTip?.height == (hasScannedBlock ? 99 : nil))
    #expect(monitor.height == nil)
    #expect(monitor.confirmed == nil)
    #expect(monitor.transactions.isEmpty)
    #expect(monitor.balanceTitle == "Verified balance")
    #expect(monitor.activityStatusTitle == "Verifying blocks")
}

@Test func confirmationsUseTheVerifiedTipAndAttributionComesFromTheReceiptField() throws {
    let reply = try monitorReply(status: "disconnected", complete: true)
    let monitor = try #require(reply.monitor)
    let authenticated = try #require(monitor.transactions.first { $0.id == "authenticated" })
    let observed = try #require(monitor.transactions.first { $0.id == "observed" })
    let future = try #require(monitor.transactions.first { $0.id == "future" })

    #expect(monitor.confirmations(for: authenticated) == 1)
    #expect(monitor.confirmations(for: observed) == 3)
    #expect(monitor.confirmations(for: future) == nil)
    #expect(authenticated.attributedInstallation == "Example Runner")
    #expect(authenticated.paid == 4_500)
    #expect(observed.attributedInstallation == nil)
    #expect(future.attributedInstallation == nil)
}

@Test func legacyWalletSnapshotDecodesWithoutMonitorFields() throws {
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names":["Personal"], "messages":[],
          "wallet":{
            "name":"Personal", "network":"mainnet", "isOffline":true, "canConnectPublic":true,
            "restricted":false, "lastVerified":false, "historyComplete":false,
            "transactions":[{"id":"legacy", "height":100, "incoming":10000, "outgoing":0}]
          }
        }
        """.utf8))
    let wallet = try #require(reply.wallet)
    #expect(wallet.name == "Personal")
    #expect(wallet.transactions.first?.incoming == 10_000)
    #expect(reply.pairingConfirmation == nil)
    #expect(reply.pairingStatus == nil)
    #expect(reply.monitors == nil)
    #expect(reply.monitor == nil)
}

@Test func pairingSnapshotPreservesTheRequestAndBothSigningKeys() throws {
    let runnerKey = "02" + String(repeating: "ab", count: 32)
    let macKey = "03" + String(repeating: "cd", count: 32)
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names":[], "messages":[],
          "pairingConfirmation":{
            "id":"pairing-id", "owner":"trusted-owner", "request":"installation-request",
            "runnerKey":"\(runnerKey)", "macKey":"\(macKey)"
          }
        }
        """.utf8))
    let confirmation = try #require(reply.pairingConfirmation)
    #expect(confirmation.id == "pairing-id")
    #expect(confirmation.request == "installation-request")
    #expect(confirmation.runnerKey == runnerKey)
    #expect(confirmation.macKey == macKey)
    #expect(reply.pairedMonitor == nil)
}

@Test(arguments: [nil, "Private delivery needs setup.", "Waiting for the installation’s account."] as [String?])
func pairedInstallationStatusIsOptional(status: String?) throws {
    let field = status.map { ", \"pairingStatus\": \"\($0)\"" } ?? ""
    let reply = try JSONDecoder().decode(
        WalletReply.self, from: Data("{\"names\":[],\"messages\":[]\(field)}".utf8)
    )
    #expect(reply.pairingStatus == status)
    #expect(reply.pairingConfirmation == nil)
    #expect(reply.pairedMonitor == nil)
}

@Test(arguments: [nil, false, true] as [Bool?])
func deliveredBackupAvailabilityIsOptionalAndExplicit(available: Bool?) throws {
    let state = available.map { ", \"deliveredBackupAvailable\": \($0)" } ?? ""
    let reply = try monitorReply(
        status: "offline", complete: false, activityJSON: verifiedActivityJSON + state
    )
    let monitor = try #require(reply.monitor)
    #expect(monitor.deliveredBackupAvailable == available)
    #expect(!monitor.recoveryConfigured)
}

@Test(arguments: [
    (#""ask""#, "Ask in chat"),
    (#""default""#, "Use default"),
    (nil, "Unavailable"),
    ("null", "Unavailable"),
    (#""future""#, "Unavailable"),
    ("true", "Unavailable"),
] as [(String?, String)])
func chatReviewPreferenceKeepsTheAuthenticatedReport(reviewJSON: String?, label: String) throws {
    let reply = try monitorReply(status: "connected", complete: true, reviewJSON: reviewJSON)
    let report = try #require(reply.monitor?.permissions)
    #expect(report.chatReviewLabel == label)
    #expect(report.source == "Example Runner")
    #expect(report.observedAt == 1_800_000_000)
    #expect(report.stale)
    #expect(report.clientGrant == "active")
}

private let verifiedActivityJSON = """
    "height":104, "blockHash":"balance-block", "lastChecked":1799999999, "confirmed":6800,
    "transactions":[
      {"id":"authenticated", "height":104, "incoming":5300, "outgoing":10000,
       "fee":200, "confirmedBy":"Example Runner", "paid":4500},
      {"id":"observed", "height":102, "incoming":2300, "outgoing":4900},
      {"id":"future", "height":105, "incoming":10000, "outgoing":0,
       "confirmedBy":"Example Runner"}
    ]
    """

private func monitorReply(
    status: String, complete: Bool, reviewJSON: String? = nil,
    activityJSON: String = verifiedActivityJSON, recoveryConfigured: Bool = false
) throws -> WalletReply {
    let review = reviewJSON.map { ", \"review\": \($0)" } ?? ""
    return try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names":[], "messages":[], "monitors":["Example Monitor"],
          "monitor":{
            "name":"Example Monitor", "runnerName":"Example Runner", "network":"chipnet",
            "path":"m/44'/1'/0'", "identity":"example-identity", "receiveAddress":"example-address",
            "status":"\(status)", "receiveEnd":64, "changeEnd":64,
            "historyComplete":\(complete), "recoveryConfigured":\(recoveryConfigured),
            "permissions":{
              "observedAt":1800000000, "source":"Example Runner", "spending":"Owner approval",
              "clientGrant":"active", "capabilityNames":["read","receive"], "stale":true\(review)
            },
            \(activityJSON)
          }
        }
        """.utf8))
}
