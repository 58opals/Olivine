import Foundation
import Testing
@testable import OlivineApp

@MainActor
@Test(arguments: [
    (false, "local_enrollment_words", true),
    (false, "local_enrollment_status", false),
    (true, "local_enrollment_words", false),
])
func localRecoveryWordsAppearOnlyForTheOwnerRequest(
    protectedLaunch: Bool, action: String, showsWords: Bool
) throws {
    let session = WalletSession(executable: nil, usesProtectedLaunch: protectedLaunch)
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[],"messages":[],
            "localEnrollment":{"stage":"recover","network":"mainnet","review":"owner"},
            "localEnrollmentWords":{"words":"disposable fixture","network":"mainnet",
                "path":"m/44'/145'/0'","seedPassphrase":false}}
        """.utf8))
    let words = session.applyLocalEnrollmentReply(reply, action: action)
    #expect((words != nil) == showsWords)
    #expect(session.localEnrollment?.stage == (protectedLaunch ? nil : .recover))
    #expect(session.enrollment == nil)
    #expect(session.enrollmentCopy == nil)
}

@MainActor
@Test
func aLocalAdapterFailureKeepsTheSavedWalletAtRegistration() throws {
    let session = WalletSession(executable: nil)
    let reply = try JSONDecoder().decode(WalletReply.self, from: Data("""
        {"names":[],"messages":[],"error":"Client unavailable",
            "localEnrollment":{"stage":"register","review":"full-delegation"}}
        """.utf8))
    #expect(session.applyLocalEnrollmentReply(reply, action: "local_enrollment_activate") == nil)
    #expect(session.localEnrollment?.stage == .register)
    #expect(session.localEnrollment?.review == "full-delegation")
    #expect(session.localEnrollmentError == "Client unavailable")
    #expect(session.monitor == nil)
    #expect(!session.showsEnrollmentReadiness)
}
