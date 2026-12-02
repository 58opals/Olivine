import Foundation
import Testing
@testable import OlivineApp

@Test(arguments: [
    ("connected", true, "Verified balance"),
    ("connected", false, "Verified subtotal"),
    ("disconnected", true, "Last verified balance"),
    ("stale", false, "Last verified subtotal"),
    ("syncing", false, "Last verified subtotal"),
    ("offline", false, "Last verified subtotal"),
    ("unavailable", false, "Last verified subtotal"),
])
func balanceLabelsDescribeFreshnessAndCoverage(status: String, complete: Bool, label: String) throws {
    let reply = try monitorReply(status: status, complete: complete)
    let monitor = try #require(reply.monitor)
    #expect(monitor.balanceTitle == label)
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
    #expect(reply.monitors == nil)
    #expect(reply.monitor == nil)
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

private func monitorReply(status: String, complete: Bool, reviewJSON: String? = nil) throws -> WalletReply {
    let review = reviewJSON.map { ", \"review\": \($0)" } ?? ""
    return try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names":[], "messages":[], "monitors":["Example Monitor"],
          "monitor":{
            "name":"Example Monitor", "runnerName":"Example Runner", "network":"chipnet",
            "path":"m/44'/1'/0'", "identity":"example-identity", "receiveAddress":"example-address",
            "status":"\(status)", "height":104, "receiveEnd":64, "changeEnd":64,
            "historyComplete":\(complete), "recoveryConfigured":false,
            "permissions":{
              "observedAt":1800000000, "source":"Example Runner", "spending":"Owner approval",
              "clientGrant":"active", "capabilityNames":["read","receive"], "stale":true\(review)
            },
            "transactions":[
              {"id":"authenticated", "height":104, "incoming":5300, "outgoing":10000,
               "fee":200, "confirmedBy":"Example Runner", "paid":4500},
              {"id":"observed", "height":102, "incoming":2300, "outgoing":4900},
              {"id":"future", "height":105, "incoming":10000, "outgoing":0,
               "confirmedBy":"Example Runner"}
            ]
          }
        }
        """.utf8))
}
