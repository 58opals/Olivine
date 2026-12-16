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
    #expect(reply.monitor == nil)
    #expect(reply.executableUpdate == nil)
}

@MainActor
@Test
func protectedFirstEnrollmentProjectsWaitingAndPreservesLegacyStartup() throws {
    let session = WalletSession(executable: nil)
    let startup = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot),
            "protectedEnrollment":{"identityCreated":true,"network":"chipnet"}}
        """.utf8))
    #expect(session.applyReply(startup, action: "monitor_enrollment_start"))
    #expect(session.protectedEnrollment?.identityCreated == true)
    #expect(session.protectedEnrollment?.network == "chipnet")
    #expect(session.enrollmentCopy == nil)
    #expect(session.initialAddAgentRoute == .paired)
    let legacy = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot)}
        """.utf8))
    #expect(session.applyReply(legacy, action: "snapshot"))
    #expect(session.protectedEnrollment == nil)
    #expect(session.initialAddAgentRoute == .local)
}

@MainActor
@Test
func anInheritedLaunchWithARefusedVerifierNeverWritesAnOwnerFrame() async throws {
    let requests = Pipe()
    let replies = Pipe()
    do {
        _ = try await WalletAppProcess.adopt(
            executable: URL(filePath: "/usr/bin/false"),
            requests: requests.fileHandleForWriting, replies: replies.fileHandleForReading
        )
        Issue.record("A refused executable verifier opened the protected session")
    } catch WalletAppProcess.LaunchError.protectedLaunchRefused {
        // The refusal closes the request pipe before the first frame.
    }
    #expect(try requests.fileHandleForReading.readToEnd()?.isEmpty != false)
}

@Test(arguments: [Data(), Data([64]), Data([64, 0, 0, 0, 123])])
func aStalledOwnerHandoffTimesOutWithOnlyTheLaunchCheckSent(partialReply: Data) async throws {
    let requests = Pipe()
    let replies = Pipe()
    let stalledWriter = replies.fileHandleForWriting
    try stalledWriter.write(contentsOf: partialReply)
    let connection = WalletConnection(
        requests: requests.fileHandleForWriting, replies: replies.fileHandleForReading
    )
    let watchdog = Task {
        do { try await Task.sleep(for: .seconds(2)) } catch { return false }
        try? stalledWriter.close()
        return true
    }
    let started = ContinuousClock.now
    do {
        try await connection.confirmProtectedLaunch(timeout: .milliseconds(25))
        Issue.record("A stalled engine completed the protected launch")
    } catch {
        #expect(started.duration(to: .now) >= .milliseconds(25))
    }
    watchdog.cancel()
    let neededWatchdog = await watchdog.value
    #expect(!neededWatchdog, "The launch check must finish while the incomplete reply pipe is still open.")
    try? stalledWriter.close()
    await connection.close()
    let recorded = try requests.fileHandleForReading.readToEnd()
    let frame = try #require(recorded)
    #expect(frame.count > 4)
    let fields = try JSONDecoder().decode([String: String].self, from: Data(frame.dropFirst(4)))
    #expect(fields == ["action": "protected_launch_check"])
}

@Test
func aCompleteProtectedLaunchReplyIsAccepted() async throws {
    let requests = Pipe()
    let replies = Pipe()
    let connection = WalletConnection(
        requests: requests.fileHandleForWriting, replies: replies.fileHandleForReading
    )
    let body = Data(#"{"names":[],"messages":[],"protectedLaunch":true}"#.utf8)
    try replies.fileHandleForWriting.write(contentsOf: Data([UInt8(body.count), 0, 0, 0]) + body)
    try await connection.confirmProtectedLaunch()
    await connection.close()
}

@MainActor
@Test
func protectedWindowDoesNotOfferTheSeparateOwnerWalletProcess() throws {
    let executable = URL(fileURLWithPath: "/synthetic/bin/olivine")
    let catalog = URL(fileURLWithPath: "/synthetic/owner-catalog")
    let protectedSession = WalletSession(executable: executable, directory: catalog, usesProtectedLaunch: true)
    #expect(protectedSession.ownerAccess == nil)
    let missingEngine = WalletSession(executable: nil, directory: catalog)
    #expect(missingEngine.ownerAccess == nil)
    let ownerSession = WalletSession(executable: executable, directory: catalog)
    let ownerAccess = try #require(ownerSession.ownerAccess)
    #expect(ownerAccess.executable == executable)
    #expect(ownerAccess.directory == catalog)
}

@Test(arguments: [false, true])
func executableUpdateExpiresAtTheDeadlineEvenWithACachedPendingReply(automatic: Bool) {
    let review = ExecutableUpdateReview(
        status: .pending, enrollment: "original", installation: "runner", review: "review",
        previousRevision: "0", previousSha256: "first", revision: "1", replacementSha256: "second",
        expiresAt: 300, approval: nil
    )
    #expect(review.status(at: 299) == .pending)
    #expect(review.confirmation(vault: "fixture", automatic: automatic, now: 299) != nil)
    for now in [300.0, 301.0] {
        #expect(review.status(at: now) == .expired)
        #expect(review.confirmation(vault: "fixture", automatic: automatic, now: now) == nil)
    }
    #expect(review.confirmation(vault: "fixture", automatic: automatic) == nil)
}

@Test
func fileSelectionFailureRequiresANewChoiceOrEditBeforeUse() {
    var selection = FileSelection()
    let first = URL(filePath: "/sample/first")
    let next = URL(filePath: "/sample/next")
    let failure = CocoaError(.fileReadNoPermission, userInfo: [NSFilePathErrorKey: next.path])
    let unavailable = selection.receive(.failure(failure))
    #expect(unavailable == nil && selection.failed && !selection.isReady)
    let selected = selection.receive(.success(first))
    #expect(selected == first.path && selection.isReady)
    let cancelled = selection.receive(.failure(CocoaError(.userCancelled)))
    #expect(cancelled == nil && !selection.failed && selection.path == first.path && selection.isReady)
    let failed = selection.receive(.failure(failure))
    #expect(failed == nil && selection.failed && selection.path == first.path && !selection.isReady)
    selection.path = first.path
    #expect(!selection.isReady)
    let retry = selection.receive(.success(next))
    #expect(retry == next.path && selection.path == next.path && selection.isReady)
    selection.receive(.failure(failure))
    selection.receive(.success(next))
    #expect(selection.isReady)
    selection.receive(.failure(failure))
    selection.path = first.path
    #expect(!selection.failed && selection.isReady)
}

@MainActor
@Test
func executableUpdateUsesTheExactReviewAndClearsItWhenTheAccountChanges() throws {
    let session = WalletSession(executable: nil)
    let owner = try monitorReply(status: "offline", complete: false,
                                 snapshotJSON: ", \(emptyActivitySnapshot)")
    #expect(session.applyReply(owner, action: "monitor_open", fields: ["name": "Example Monitor"]))
    let pending = try monitorReply(status: "offline", complete: false, snapshotJSON: """
        , \(emptyActivitySnapshot),
        "executableUpdate": {"status":"pending","enrollment":"original-enrollment",
            "installation":"Example Runner","review":"exact-review",
            "previousRevision":"0","previousSha256":"old-digest","revision":"1",
            "replacementSha256":"replacement-digest","expiresAt":1800000000}
        """)
    #expect(session.applyReply(pending, action: "monitor_update_stage"))
    session.applyBackgroundSnapshot(owner)
    let review = try #require(session.executableUpdate)
    #expect(review.previousSha256 == "old-digest")
    #expect(review.replacementSha256 == "replacement-digest")
    #expect(review.confirmation(vault: "", now: 1_799_999_999) == nil)
    #expect(review.confirmation(vault: "fixture", now: 1_799_999_999) == [
        "enrollment": "original-enrollment", "review": "exact-review",
        "approve": "yes", "vault": "fixture",
    ])
    let approved = try monitorReply(status: "offline", complete: false, snapshotJSON: """
        , \(emptyActivitySnapshot),
        "executableUpdate": {"status":"approved","enrollment":"original-enrollment",
            "installation":"Example Runner","review":"exact-review",
            "previousRevision":"0","previousSha256":"old-digest","revision":"1",
            "replacementSha256":"replacement-digest","expiresAt":1800000000,"approval":"signed-approval"}
        """)
    #expect(session.applyReply(approved, action: "monitor_update_approve"))
    #expect(session.executableUpdate?.approval == "signed-approval")
    #expect(session.executableUpdate?.status(at: 1_800_000_001) == .approved)
    #expect(session.executableUpdate?.confirmation(vault: "fixture", now: 1_799_999_999) == nil)

    let delivered = try monitorReply(status: "offline", complete: false, snapshotJSON: """
        , \(emptyActivitySnapshot), "executableUpdateAutomatic":true,
        "executableUpdate": {"status":"pending","enrollment":"original-enrollment",
            "installation":"Example Runner","review":"new-protected-review",
            "previousRevision":"0","previousSha256":"old-digest","revision":"1",
            "replacementSha256":"replacement-digest","expiresAt":1800000100}
        """)
    #expect(session.applyReply(delivered, action: "monitor_update_open"))
    session.applyBackgroundSnapshot(owner)
    #expect(session.executableUpdateAutomatic == true)
    #expect(session.executableUpdate?.confirmation(vault: "fixture", automatic: true, now: 1_800_000_099) == [
        "enrollment": "original-enrollment", "review": "new-protected-review",
        "approve": "yes", "vault": "fixture", "automatic": "yes",
    ])
    let other = try monitorReply(status: "offline", complete: false,
                                 snapshotJSON: ", \(emptyActivitySnapshot)", name: "Different Monitor")
    #expect(session.applyReply(other, action: "monitor_open", fields: ["name": "Different Monitor"]))
    #expect(session.executableUpdate == nil)
    #expect(session.executableUpdateAutomatic == nil)
}

@Test func combinedActivityRetainsLocalNamesAndUnknownCoverage() throws {
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names": [], "messages": [], "allActivity": {
            "accounts": [{"name":"agent-01","displayName":"Research Assistant 연구","platform":"Linux","status":"stale"}],
            "networks": [{"network":"chipnet","complete":false,"current":false}],
            "transactions": [{"id":"tx", "network":"chipnet", "conflictingBlocks":true,
              "accounts":[{"name":"agent-01","displayName":"Research Assistant 연구","incoming":4000,"outgoing":0,"delta":4000}]}]
          }
        }
        """.utf8))
    let activity = try #require(reply.allActivity)
    let account = try #require(activity.accounts.first)
    let network = try #require(activity.networks.first)
    let transaction = try #require(activity.transactions.first)
    #expect(account.id == "agent-01")
    #expect(account.title == "Research Assistant 연구")
    #expect(account.status == .stale)
    #expect(network.confirmed == nil)
    #expect(transaction.delta == nil)
    #expect(transaction.confirmations == nil)
    #expect(transaction.accounts.first?.confirmedBy == nil)
}

@Test(arguments: [(true, ActivationCopyStatus.copied), (false, ActivationCopyStatus.failed)])
func activationCopyUsesTheWriteResult(written: Bool, status: ActivationCopyStatus) {
    #expect(ActivationCopyStatus(written: written) == status)
}

@MainActor
@Test
func activationCopyBelongsToTheRequestingAddAgentPresentation() {
    let session = WalletSession(executable: nil)
    let first = UUID()
    let reopened = UUID()

    session.queueEnrollmentCopy("unscoped fixture", for: nil)
    #expect(session.enrollmentCopy == nil)

    session.beginAddAgent(.paired, presentation: first)
    session.queueEnrollmentCopy("current fixture", for: first)
    #expect(session.enrollmentCopy == "current fixture")
    session.endAddAgent(first)
    #expect(session.enrollmentCopy == nil)

    session.beginAddAgent(.paired, presentation: reopened)
    session.queueEnrollmentCopy("late fixture", for: first)
    #expect(session.enrollmentCopy == nil)
    session.queueEnrollmentCopy("reopened fixture", for: reopened)
    #expect(session.takeEnrollmentCopy() == "reopened fixture")
    #expect(session.takeEnrollmentCopy() == nil)
}

@Test(arguments: ["Sending Account", "Combined change", "Authenticated receipt for Sending Account"])
func transferPopoverKeepsStableDetailIdentities(recipientName: String) throws {
    let data = Data("""
        {"id":"tx","network":"chipnet","conflictingBlocks":false,"delta":-219,"fee":219,"transfer":4000,
         "accounts":[{"name":"sender","displayName":"Sending Account","incoming":5781,"outgoing":10000,"delta":-4219},
                     {"name":"receiver","displayName":"\(recipientName)","incoming":4000,"outgoing":0,"delta":4000}]}
        """.utf8)
    let row = ActivityRow(try JSONDecoder().decode(AllMonitorActivity.Transaction.self, from: data))
    #expect(row.details.count == 4)
    #expect(Set(row.details.map(\.id)).count == 4)
    #expect(row.amount == "−219 sat")
    #expect(row.transferred == 4_000)
    #expect(row.fee == 219)
    if recipientName == "Sending Account" {
        #expect(row.title.contains("sender"))
        #expect(row.title.contains("receiver"))
    }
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

@Test(arguments: [
    ("chipnet", false, 104, true, true),
    ("chipnet", false, 104, true, false),
    ("chipnet", false, 104, false, true),
    ("mainnet", false, 104, true, true),
    ("chipnet", true, 104, true, true),
    ("chipnet", false, 103, true, true),
])
func transferUsesOwnSignedChangesAndOnlyJoinsMatchingProjection(
    network: String, conflicting: Bool, height: UInt64, matchesInputs: Bool, hasFee: Bool
) throws {
    let sender = try monitorReply(status: "connected", complete: true, activityJSON: """
        "height":104, "transactions":[{"id":"transfer","height":104,"incoming":5781,"outgoing":10000,"delta":-4219}]
        """, name: "sender")
    let receiver = try monitorReply(status: "connected", complete: true, activityJSON: """
        "height":104, "transactions":[{"id":"transfer","height":104,"incoming":4000,"outgoing":0,"delta":4000}]
        """, name: "receiver")
    let fee = hasFee ? #", "fee":219"# : ""
    let combined = try JSONDecoder().decode(AllMonitorActivity.Transaction.self, from: Data("""
        {"id":"transfer","network":"\(network)","conflictingBlocks":\(conflicting),"height":\(height),
         "delta":-219,"transfer":4000\(fee),
         "accounts":[{"name":"sender","incoming":\(matchesInputs ? 5781 : 4781),"outgoing":10000,"delta":-4219},
                     {"name":"receiver","incoming":4000,"outgoing":0,"delta":4000}]}
        """.utf8))
    let combinedRow = ActivityRow(combined)
    #expect(combinedRow.amount == "−219 sat")
    #expect(combinedRow.transferred == 4_000)
    #expect(combinedRow.fee == (hasFee ? 219 : nil))

    let senderOverview = try #require(sender.monitor)
    let receiverOverview = try #require(receiver.monitor)
    let from = ActivityRow(try #require(senderOverview.transactions.first), monitor: senderOverview, combined: combined)
    let to = ActivityRow(try #require(receiverOverview.transactions.first), monitor: receiverOverview, combined: combined)
    let compatibleBlock = network == "chipnet" && !conflicting && height == 104
    #expect(from.amount == "−\(satoshis(4_219))")
    #expect(to.amount == "+\(satoshis(4_000))")
    #expect(from.kind == (compatibleBlock && matchesInputs ? .transfers : .sent))
    #expect(to.kind == (compatibleBlock ? .transfers : .received))
    #expect(from.transferred == (compatibleBlock && matchesInputs ? 4_000 : nil))
    #expect(to.transferred == (compatibleBlock ? 4_000 : nil))
    #expect(from.fee == (compatibleBlock && matchesInputs && hasFee ? 219 : nil))
    #expect(to.fee == (compatibleBlock && hasFee ? 219 : nil))
    #expect(!from.details.contains { $0.name == "Reported account payment" })
}

@Test func automaticSymbolColorsRetainExplicitAndInactiveChoicesOnReopen() throws {
    let ids = Set((0..<8).map { "account-\($0)" })
    var colors = MonitorSymbolPreferences(accountIDs: ids)
    #expect(Set(colors.assignments.values.map(\.color)).count == 8)
    colors.choose(.green, for: "account-0")
    colors.choose(.green, for: "account-1")
    let encoded = try #require(colors.encoded())
    var reopened = MonitorSymbolPreferences(accountIDs: ids.union(["account-8"]), saved: encoded)
    #expect(reopened.assignment(for: "account-8").choice == nil)
    #expect(reopened.assignment(for: "account-8").color == .red)
    for id in ids { #expect(reopened.assignment(for: id) == colors.assignment(for: id)) }
    reopened.choose(nil, for: "account-0")
    #expect(reopened.assignment(for: "account-0").color == .orange)
    #expect(reopened.assignment(for: "account-0").choice == nil)
    #expect(reopened.assignment(for: "account-1").choice == .green)
    let saved = try #require(reopened.encoded())
    let unavailable = MonitorSymbolPreferences(accountIDs: [], saved: saved)
    #expect(!unavailable.needsSaving)
    #expect(unavailable.assignment(for: "account-1").choice == .green)
}

@Test func openingOneTransactionDismissesThePreviousOneAndFilteringClearsIt() {
    var browsing = ActivityBrowsing()
    browsing.setTransactionDetails(for: "mainnet/tx", presented: true)
    browsing.setTransactionDetails(for: "chipnet/tx", presented: true)
    browsing.setTransactionDetails(for: "mainnet/tx", presented: false)
    #expect(browsing.transactionDetails == "chipnet/tx")
    browsing.filter = .transfers
    #expect(browsing.transactionDetails == nil)
    browsing.setTransactionDetails(for: "chipnet/tx", presented: true)
    browsing.query = "payment"
    #expect(browsing.transactionDetails == nil)
}

@Test func activityDatesShareOneZoneAcrossMidnight() throws {
    let calendar = Calendar(identifier: .gregorian)
    let locale = Locale(identifier: "en_US")
    let utc = ActivityDates(calendar: calendar, locale: locale, timeZone: .gmt)
    let seoul = ActivityDates(calendar: calendar, locale: locale, timeZone: try #require(TimeZone(identifier: "Asia/Seoul")))
    let transfer = Date(timeIntervalSince1970: 1_796_481_120)
    let nextLocalDay = Date(timeIntervalSince1970: 1_796_483_100)
    #expect(utc.day(containing: transfer) == utc.day(containing: nextLocalDay))
    #expect(utc.heading(for: utc.day(containing: transfer), now: transfer) == "Saturday, December 5")
    #expect(utc.clockTime(for: transfer).contains("2:32"))
    #expect(utc.detailsTime(for: transfer).contains(utc.clockTime(for: transfer)))
    #expect(seoul.day(containing: transfer) != seoul.day(containing: nextLocalDay))
    #expect(seoul.heading(for: seoul.day(containing: nextLocalDay), now: nextLocalDay) == "Sunday, December 6")
    #expect(seoul.clockTime(for: nextLocalDay).contains("12:05"))
    #expect(seoul.detailsTime(for: nextLocalDay).contains(seoul.clockTime(for: nextLocalDay)))
}

@Test func automaticColorBreaksLeastUsedTiesToDistinguishMatchingSymbols() throws {
    let initialIDs = Set((0..<8).map { "monitor-\($0)" })
    let initial = MonitorSymbolPreferences(accountIDs: initialIDs)
    #expect(Set(initial.assignments.values.map(\.color)).count == 8)

    let newID = "monitor-93"
    #expect(MonitorBadge(accountID: newID).symbol == MonitorBadge(accountID: "monitor-0").symbol)
    let ids = initialIDs.union([newID])
    var colors = MonitorSymbolPreferences(accountIDs: ids, saved: try #require(initial.encoded()))
    #expect(initialIDs.allSatisfy { colors.assignment(for: $0) == initial.assignment(for: $0) })
    let badges = Set(ids.map { "\(MonitorBadge(accountID: $0).symbol)/\(colors.assignment(for: $0).color.rawValue)" })
    #expect(badges.count == ids.count)
    colors.choose(initial.assignment(for: "monitor-0").color, for: newID)
    #expect(colors.assignment(for: newID).choice == initial.assignment(for: "monitor-0").color)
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
    (nil, "Unreported"),
    ("null", "Unreported"),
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

@MainActor
@Test(arguments: ["Could not open the private monitor profile.", nil] as [String?])
func missingActivitySnapshotRetainsPendingEnrollmentAndRecovers(error: String?) throws {
    let session = WalletSession(executable: nil)
    session.start()
    let unrelated = try #require(session.error)
    let healthy = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot),
         "enrollment":{"stage":"access","name":"Cedar","network":"chipnet","defaultPath":"m/44'/1'/0'"}}
        """.utf8))
    session.applyBackgroundSnapshot(healthy)
    #expect(session.allActivity != nil)
    #expect(session.enrollment?.stage == .access)

    var fields: [String: Any] = ["names": [], "messages": []]
    fields["error"] = error.map { $0 as Any }
    let failure = try JSONSerialization.data(withJSONObject: fields)
    session.applyBackgroundSnapshot(try JSONDecoder().decode(WalletReply.self, from: failure))
    #expect(session.allActivity == nil)
    #expect(session.monitorError == (error ?? "Could not load the monitor activity."))
    #expect(session.enrollment?.stage == .access)

    session.applyBackgroundSnapshot(healthy)
    #expect(session.allActivity?.accounts.isEmpty == true)
    #expect(session.monitorError == nil)
    #expect(session.error == unrelated)
    #expect(session.enrollment?.stage == .access)
}

@MainActor
@Test(arguments: [false, true])
func missingActivitySnapshotHidesTheSelectionUntilItsIdentityReturns(sameMonitor: Bool) throws {
    let session = WalletSession(executable: nil)
    let first = try monitorReply(status: "connected", complete: true, snapshotJSON: """
        , \(emptyActivitySnapshot),
        "enrollment":{"stage":"ready","name":"Cedar","network":"chipnet","defaultPath":"m/44'/1'/0'"}
        """)
    #expect(session.applyReply(first, action: "monitor_open", fields: ["name": "Example Monitor"]))
    #expect(session.monitor?.confirmed == 6_800)
    session.recoveryProof = "Verified fixture"

    let failed = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[],"messages":[],"error":"Could not open the private monitor profile."}
        """.utf8))
    session.applyBackgroundSnapshot(failed)
    #expect(session.monitor == nil)
    #expect(session.allActivity == nil)
    #expect(session.recoveryProof == nil)

    let restored = try monitorReply(status: "disconnected", complete: true,
        snapshotJSON: ", \(emptyActivitySnapshot)",
        name: sameMonitor ? "Example Monitor" : "Different Monitor")
    session.applyBackgroundSnapshot(restored)
    #expect(session.monitor?.name == (sameMonitor ? "Example Monitor" : nil))
    #expect((session.allActivity != nil) == sameMonitor)
    #expect(session.recoveryProof == nil)
}

@MainActor
@Test(arguments: [true, false])
func earlierDeliveryOnlySelectsTheInstallationTheOwnerAccepted(matches: Bool) throws {
    let session = WalletSession(executable: nil)
    let waiting = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot),
         "pairedMonitor":"Example Runner",
         "pairingConfirmation":{"id":"request-id","owner":"owner","request":"public-request",
                                "runnerKey":"runner-public","macKey":"mac-public"}}
        """.utf8))
    session.applyBackgroundSnapshot(waiting)
    #expect(session.monitor == nil)
    #expect(session.pairingConfirmation?.id == "request-id")
    #expect(session.pairedMonitor == "Example Runner")

    let reply = try monitorReply(status: "offline", complete: false, snapshotJSON: ", \(emptyActivitySnapshot)")
    #expect(session.applyReply(reply, action: "monitor_accept_paired",
                               accepting: matches ? "Example Runner" : "Different Runner") == matches)
    #expect(session.monitor?.runnerName == (matches ? "Example Runner" : nil))
}

@MainActor
@Test
func removingAndShowingAMonitorMovesTheSameAccountBetweenLists() throws {
    let session = WalletSession(executable: nil)
    let visible = """
        "allActivity":{"accounts":[{"name":"Example Monitor","status":"offline"}],
                       "networks":[],"transactions":[]}
        """
    let first = try monitorReply(status: "connected", complete: true, snapshotJSON: ", \(visible)")
    let target = ["name": "Example Monitor"]
    #expect(session.applyReply(first, action: "monitor_open", fields: target))
    session.recoveryProof = "Open recovery fixture"

    let hidden = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot),
         "hiddenMonitors":[{"name":"Example Monitor","displayName":"Example Monitor","network":"chipnet"}]}
        """.utf8))
    #expect(session.applyReply(hidden, action: "monitor_remove", fields: target))
    #expect(session.monitor == nil)
    #expect(session.recoveryProof == nil)
    #expect(session.allActivity?.accounts.isEmpty == true)
    #expect(session.hiddenMonitors.map(\.id) == ["Example Monitor"])

    let shown = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(visible), "hiddenMonitors":[]}
        """.utf8))
    #expect(session.applyReply(shown, action: "monitor_show", fields: target))
    #expect(session.allActivity?.accounts.map(\.id) == ["Example Monitor"])
    #expect(session.hiddenMonitors.isEmpty)
    #expect(session.monitor == nil)
}

@MainActor
@Test(arguments: ["monitor_local_recovery_verify", "monitor_local_recovery_restore"])
func localRecoveryAcknowledgesOnlyTheSelectedLocalAccount(action: String) throws {
    let session = WalletSession(executable: nil)
    let selected = try monitorReply(
        status: "offline", complete: false,
        snapshotJSON: ", \(emptyActivitySnapshot)", localWallet: true
    )
    let paired = try monitorReply(
        status: "offline", complete: false, snapshotJSON: ", \(emptyActivitySnapshot)"
    )
    let named = ["name": "Example Monitor"]
    let scoped = ["monitor": "Example Monitor"]
    #expect(session.applyReply(selected, action: "monitor_open", fields: named))
    #expect(session.applyReply(selected, action: action, fields: scoped))
    #expect(!session.applyReply(paired, action: action, fields: scoped))
    #expect(session.monitor == nil)
    #expect(session.applyReply(selected, action: "monitor_open", fields: named))
    #expect(!session.applyReply(selected, action: action, fields: ["monitor": "Other Monitor"]))
    #expect(session.recoveryProof == nil)
}

@MainActor
@Test(arguments: [true, false])
func localRetirementRequiresADurableStatusForTheSelectedAccount(retired: Bool) throws {
    let session = WalletSession(executable: nil)
    let activity = ", \(emptyActivitySnapshot)"
    let original = try monitorReply(status: "offline", complete: false, snapshotJSON: activity, localWallet: true)
    let reply = try monitorReply(
        status: "offline", complete: false, snapshotJSON: activity, localWallet: true,
        retirement: retired ? "retired" : "unavailable"
    )
    let name = "Example Monitor"
    #expect(session.applyReply(original, action: "monitor_open", fields: ["name": name]))
    #expect(session.applyReply(reply, action: "monitor_retire", fields: ["monitor": name]) == retired)
    #expect(session.monitor?.retirement == (retired ? .retired : nil))
    #expect(session.monitor?.localAccess?.revocationConfirmed != true)
}

@Test(arguments: [
    (#"{"retainedAdmission":true,"chainCoverage":"stale"}"#, "Payment confirmation unknown", "Chain evidence is stale"),
    (#"{"retainedAdmission":false,"chainCoverage":"current"}"#, "Pending status unavailable", "Chain coverage verified"),
    (nil, "Pending status unavailable", "Chain evidence unavailable"),
] as [(String?, String, String)])
func pendingPaymentEvidenceStaysSeparateFromVerifiedActivity(evidenceJSON: String?, title: String, coverage: String) throws {
    let reply = try monitorReply(
        status: "offline", complete: false, activityJSON: #""transactions": []"#, localWallet: true,
        retirement: "retired", paymentEvidence: evidenceJSON
    )
    let monitor = try #require(reply.monitor)
    let evidence = monitor.paymentEvidence ?? .unavailable
    #expect(evidence.title == title)
    #expect(evidence.chainCoverage.title == coverage)
    #expect(monitor.confirmed == nil)
    #expect(monitor.transactions.isEmpty)
    #expect(monitor.retirement == .retired)
}

@MainActor
@Test
func removingAMonitorCannotAcknowledgeAHiddenDifferentAccount() throws {
    let session = WalletSession(executable: nil)
    let first = try monitorReply(status: "connected", complete: true, snapshotJSON: ", \(emptyActivitySnapshot)")
    let target = ["name": "Example Monitor"]
    #expect(session.applyReply(first, action: "monitor_open", fields: target))
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot),
         "hiddenMonitors":[{"name":"Other Monitor","displayName":"Other Monitor","network":"chipnet"}]}
        """.utf8))
    #expect(!session.applyReply(reply, action: "monitor_remove", fields: target))
    #expect(session.hiddenMonitors.isEmpty)
}

@Test(arguments: [
    ("lastReported", false, "Last reported"),
    ("unavailable", false, "No authenticated report"),
    ("stopUnconfirmed", false, "Stop unconfirmed"),
    ("cleanupPending", true, "Access stopped, cleanup pending"),
    ("stopped", true, "Access stopped"),
])
func localAccessStatusSeparatesGrantRevocationFromCleanup(status: String, revoked: Bool, title: String) throws {
    let reply = try monitorReply(status: "offline", complete: false,
        activityJSON: #""transactions":[],"localAccess":"\#(status)""#)
    let access = try #require(reply.monitor?.localAccess)
    #expect(access.revocationConfirmed == revoked)
    #expect(access.title == title)
}

@MainActor
@Test
func theMonitorRejectsAnUnsolicitedSelectionEvenWithAReadyFlag() throws {
    let session = WalletSession(executable: nil)
    session.applyBackgroundSnapshot(try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[], "messages":[], \(emptyActivitySnapshot)}
        """.utf8)))
    let reply = try monitorReply(status: "connected", complete: true, snapshotJSON: """
        , \(emptyActivitySnapshot),
        "enrollment":{"stage":"ready","name":"Example Monitor","network":"chipnet",
                      "defaultPath":"m/44'/1'/0'","monitorId":"Example Monitor"}
        """)
    session.applyBackgroundSnapshot(reply)
    #expect(session.monitor == nil)
    #expect(session.allActivity == nil)
    #expect(session.error != nil)
}

@MainActor
@Test(arguments: [
    (true, "Example Monitor", "connected", true),
    (false, "Example Monitor", "connected", false),
    (true, "Different Monitor", "connected", false),
    (true, "Example Monitor", "stale", false),
])
func onlyTheFreshMatchingEnrollmentShowsReadiness(
    completedNow: Bool, monitorId: String, status: String, expected: Bool
) throws {
    let session = WalletSession(executable: nil)
    let reply = try monitorReply(
        status: status, complete: true, recoveryConfigured: true, snapshotJSON: """
            , \(emptyActivitySnapshot),
            "enrollment":{"stage":"ready","name":"Example Monitor","network":"chipnet",
                          "defaultPath":"m/44'/1'/0'","monitorId":"\(monitorId)",
                          "justCompleted":\(completedNow)}
            """
    )
    #expect(session.applyReply(reply, action: "monitor_open", fields: ["name": "Example Monitor"]))
    #expect(session.showsEnrollmentReadiness == expected)

    let later = try monitorReply(
        status: "connected", complete: true, recoveryConfigured: true, snapshotJSON: """
            , \(emptyActivitySnapshot),
            "enrollment":{"stage":"ready","name":"Example Monitor","network":"chipnet",
                          "defaultPath":"m/44'/1'/0'","monitorId":"Example Monitor"}
            """
    )
    session.applyBackgroundSnapshot(later)
    #expect(session.enrollment?.stage == .ready)
    #expect(!session.showsEnrollmentReadiness)
}

private let emptyActivitySnapshot = """
    "allActivity":{"accounts":[],"networks":[],"transactions":[]}
    """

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
    activityJSON: String = verifiedActivityJSON, recoveryConfigured: Bool = false,
    snapshotJSON: String = "", name: String = "Example Monitor", localWallet: Bool = false,
    retirement: String? = nil, paymentEvidence: String? = nil
) throws -> WalletReply {
    let review = reviewJSON.map { ", \"review\": \($0)" } ?? ""
    let retired = retirement.map { ", \"retirement\": \"\($0)\"" } ?? ""
    let pending = paymentEvidence.map { ", \"paymentEvidence\": \($0)" } ?? ""
    return try JSONDecoder().decode(WalletReply.self, from: Data("""
        {
          "names":[], "messages":[], "monitors":["\(name)"],
          "monitor":{
            "name":"\(name)", "runnerName":"Example Runner", "network":"chipnet",
            "path":"m/44'/1'/0'", "identity":"example-identity", "receiveAddress":"example-address",
            "status":"\(status)", "receiveEnd":64, "changeEnd":64,
            "historyComplete":\(complete), "recoveryConfigured":\(recoveryConfigured), "localWallet":\(localWallet)\(retired)\(pending),
            "permissions":{
              "observedAt":1800000000, "source":"Example Runner", "spending":"Owner approval",
              "clientGrant":"active", "capabilityNames":["read","receive"], "stale":true\(review)
            },
            \(activityJSON)
          }\(snapshotJSON)
        }
        """.utf8))
}
