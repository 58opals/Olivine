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
    var form = LocalEnrollmentForm()
    #expect(!LocalEnrollmentPage(session.localEnrollment, form: form).allowsReturn)
    let pending = form.takeRequest(for: session.localEnrollment)
    let retry = try #require(pending)
    #expect(retry.action == "local_enrollment_register")
    #expect(retry.fields.isEmpty)
}

private func localState(
    _ stage: LocalAgentEnrollment.Stage, recorded: Bool? = nil, update: LocalAgentEnrollment.Update? = nil
) -> LocalAgentEnrollment {
    LocalAgentEnrollment(stage: stage, target: nil, network: nil, review: nil, consentRecorded: recorded,
                         update: update, detail: nil, publicMainnet: nil, fundingAddress: nil)
}

@Test
func localCreationUsesExactVaultAndAdvancedInputs() throws {
    var form = LocalEnrollmentForm()
    form.network = "chipnet"
    form.review = "owner"
    form.path = "m/44'/1'/7'"
    form.vault = String(repeating: "é", count: 8)
    form.confirmation = String(repeating: "e\u{301}", count: 8)
    #expect(!form.canContinue(.create))
    form.confirmation = form.vault
    form.seed = " fixture-passphrase "
    #expect(!form.canContinue(.create))
    form.seedConfirmation = form.seed
    let expected = [
        "network": "chipnet", "review": "owner", "path": "m/44'/1'/7'",
        "vault": form.vault, "confirmation": form.confirmation,
        "seed": form.seed, "seed-confirmation": form.seedConfirmation,
    ]
    let pending = form.takeRequest(for: localState(.create))
    let request = try #require(pending)
    #expect(request.action == "local_enrollment_create")
    #expect(request.fields == expected)
    #expect(form.vault.isEmpty && form.confirmation.isEmpty && form.seed.isEmpty && form.seedConfirmation.isEmpty)
}

@Test
func localBackupNavigationClearsPrivateInputsAndRejectsLateReveals() {
    let state = localState(.recover)
    let display = RecoveryBackup(words: "display-only", network: "chipnet", path: "fixture", seedPassphrase: true)
    var form = LocalEnrollmentForm()
    #expect(LocalEnrollmentPage(state, form: form) == .reveal)
    #expect(!LocalEnrollmentPage.reveal.allowsReturn)
    form.vault = "disposable"
    let pending = form.beginReveal()
    #expect(form.vault.isEmpty)
    form.clearSecrets()
    form.reveal(display, for: pending)
    #expect(form.backup == nil)

    let current = form.beginReveal()
    form.reveal(display, for: current)
    #expect(LocalEnrollmentPage(state, form: form) == .backup)
    #expect(LocalEnrollmentPage(state, form: form).allowsReturn)
    form.showConfirmation(true)
    #expect(form.backup == nil && form.words.isEmpty && form.vault.isEmpty && form.seed.isEmpty)
    form.words = "entered-separately"
    form.vault = "disposable"
    form.seed = "test-only"
    form.showConfirmation(false)
    #expect(form.backup == nil && form.words.isEmpty && form.vault.isEmpty && form.seed.isEmpty)
    #expect(LocalEnrollmentPage(state, form: form) == .reveal)
}

@Test(arguments: [false, true])
func localConfirmationSendsOnlyTheCompleteReentryAndStaysAtRecovery(withPassphrase: Bool) throws {
    let seed = withPassphrase ? "  exact-\u{65}\u{301}  " : ""
    let state = localState(.recover)
    var form = LocalEnrollmentForm()
    form.showConfirmation(true)
    form.selectMethod(.full)
    form.vault = "disposable"
    form.seed = seed
    let list = try #require(RecoveryWordList.english)
    let tokens = list.words.prefix(25)
    for count in [4, 23, 25] {
        form.words = tokens.prefix(count).joined(separator: " ")
        #expect(!form.canContinue(.verify))
    }
    form.words = tokens.prefix(24).map { String($0.prefix(4)) }.joined(separator: " ")
    #expect(!form.canContinue(.verify))
    let entered = tokens.prefix(24).joined(separator: "  ")
    form.words = entered
    #expect(!LocalEnrollmentPage(state, form: form).allowsReturn)
    let pending = form.takeRequest(for: state)
    let request = try #require(pending)
    #expect(request.action == "local_enrollment_verify")
    let matches = request.fields == ["vault": "disposable", "words": entered, "seed": seed]
    let exactSeed = request.fields["seed"]?.utf8.elementsEqual(seed.utf8)
    #expect(matches && exactSeed == true)
    #expect(form.words.isEmpty && form.vault.isEmpty && form.seed.isEmpty)
    #expect(LocalEnrollmentPage(state, form: form) == .verify)
    #expect(!form.canContinue(.verify))
}

@Test(arguments: [true, false])
func localActivationRespectsRecordedConsent(recorded: Bool) throws {
    let state = localState(.delegate, recorded: recorded)
    var form = LocalEnrollmentForm()
    form.showConfirmation(true)
    form.vault = "disposable"
    let page = LocalEnrollmentPage(state, form: form)
    #expect(page == (recorded ? .resume : .allow))
    #expect(!page.allowsReturn)
    let pending = form.takeRequest(for: state)
    let request = try #require(pending)
    #expect(request.action == "local_enrollment_activate")
    #expect(request.fields == (recorded ? ["vault": "disposable"] : ["vault": "disposable", "consent": "yes"]))
    #expect(form.vault.isEmpty)
}

@Test
func localUpgradeRequiresAnExplicitDecisionForTheOfferedPair() throws {
    var form = LocalEnrollmentForm()
    let update = LocalAgentEnrollment.Update(previous: "old", replacement: "new",
                                             previousVersion: "1", replacementVersion: "2")
    let state = localState(.upgrade, update: update)
    #expect(!LocalEnrollmentPage(state, form: form).allowsReturn)
    #expect(!form.canContinue(.upgrade))
    form.vault = "disposable"
    let pending = form.takeRequest(for: state)
    let request = try #require(pending)
    #expect(request.action == "local_enrollment_upgrade")
    #expect(request.fields == ["vault": "disposable", "previous": "old", "replacement": "new"])
    #expect(form.vault.isEmpty)
}
