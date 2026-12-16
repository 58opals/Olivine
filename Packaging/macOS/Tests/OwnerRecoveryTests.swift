import Foundation
import Testing
@testable import OlivineApp

@Test
func freshSweepRequiresCurrentVerifiedBackupAndExactDigest() throws {
    let operation = try recoveryOperation("prepared")
    #expect(operation.reviewFrame(backupVerified: false, current: true, now: 100) == nil)
    #expect(operation.reviewFrame(backupVerified: true, current: false, now: 100) == nil)
    #expect(operation.title(at: 299) == "Ready for review")
    for now in [300.0, 301.0] {
        #expect(operation.title(at: now) == "Quote expired")
        #expect(operation.reviewFrame(backupVerified: true, current: true, now: now) == nil)
    }
    #expect(operation.reviewFrame(backupVerified: true, current: true, now: 299) == ["action": "approve", "digest": "fixture-digest"])
    #expect(operation.report.amountSat == "5455")
    #expect(operation.report.feeSat == "326")
    #expect(operation.report.totalDebitSat == "5781")
    #expect(operation.report.coverage.changeEndExclusive == 65536)
}

@Test(arguments: ["submissionUncertain", "conflicted", "confirmed", "chainChanged", "expired"])
func onlyAnUnresolvedSignedOperationCanRetry(_ status: String) throws {
    let operation = try recoveryOperation(status, txid: "fixture-transaction", attempts: 1, canRetry: status == "submissionUncertain")
    if status == "submissionUncertain" {
        #expect(operation.title(at: 900) == "Submission uncertain")
    }
    let frame = operation.reviewFrame(backupVerified: false, current: true, now: 900)
    #expect(frame == (status == "submissionUncertain" ? ["action": "retry", "digest": "fixture-digest"] : nil))
    #expect(operation.reviewFrame(backupVerified: true, current: false, now: 900) == nil)
    let capped = try recoveryOperation(status, txid: "fixture-transaction", attempts: 3, canRetry: false)
    #expect(capped.reviewFrame(backupVerified: true, current: true, now: 900) == nil)
}

private func recoveryOperation(_ status: String, txid: String? = nil, attempts: Int = 0, canRetry: Bool = false) throws -> OwnerRecoveryOperation {
    let document = """
    {
      "operations": [{
        "report": {
          "operation_id": "fixture-operation", "preview_digest": "fixture-digest", "status": "\(status)",
          "destination": "fixture-cashaddr", "amount_sat": "5455", "fee_sat": "326", "total_debit_sat": "5781",
          "tip": {"height": 123, "hash": "fixture-block"}, "attempts": \(attempts),
          "txid": \(txid.map { "\"\($0)\"" } ?? "null"),
          "coverage": {"first_height": 10, "receive_end_exclusive": 65536, "change_end_exclusive": 65536,
                       "immature_sat": "0", "token_output_sat": "0"}
        },
        "expiresAt": 300, "canRetry": \(canRetry)
      }]
    }
    """
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    return try #require(decoder.decode(OwnerRecoveryReply.self, from: Data(document.utf8)).operations?.first)
}
