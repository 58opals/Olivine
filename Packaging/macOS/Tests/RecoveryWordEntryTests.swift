import Foundation
import SwiftUI
import Testing
@testable import OlivineApp

private func typeLetters(_ text: String, into entry: inout RecoveryWordEntry) {
    for letter in text {
        entry.update(entry.prefix + String(letter))
    }
}

private func enter(_ word: String, into entry: inout RecoveryWordEntry) {
    typeLetters(String(word.prefix(4)), into: &entry)
    if word.count == 3 { entry.update(entry.prefix + " ") }
}

@Test
func recoveryWordListMatchesEveryCanonicalKeyAndShortWordBoundary() throws {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    let source = try Data(contentsOf: root.appending(path: "src/bip39/english.txt"))
    let list = try #require(RecoveryWordList.english)
    let identical = Data((list.words.joined(separator: "\n") + "\n").utf8) == source
    #expect(identical)
    #expect(list.words.count == 2048)
    var shorts = 0
    var stems = 0
    var entry = RecoveryWordEntry()
    for _ in 0..<23 { enter(list.words[0], into: &entry) }
    for (index, word) in list.words.enumerated() {
        if index != 0 { entry.edit(23) }
        let key = String(word.prefix(4))
        typeLetters(key, into: &entry)
        if word.count == 3 {
            shorts += 1
            if list.words.dropFirst(index + 1).first?.hasPrefix(word) == true { stems += 1 }
            guard entry.current == 23, !entry.isComplete else {
                Issue.record("Premature advance at vocabulary index \(index)")
                return
            }
            entry.update(entry.prefix + " ")
        }
        guard entry.isComplete, entry.expandedWords()?.hasSuffix(" " + word) == true else {
            Issue.record("Incorrect expansion at vocabulary index \(index)")
            return
        }
    }
    #expect(shorts == 103)
    #expect(stems == 49)
}

@Test
func recoveryEntryRejectsBulkInputInvalidCharactersAndUnknownKeys() {
    var entry = RecoveryWordEntry()
    for text in ["action", "acti", "act ", "act action", "A", "9", "é", " ", "\n", "\t", "-"] {
        entry.update(text)
        #expect(entry.invalid && entry.prefix.isEmpty)
        #expect(entry.enteredCount == 0 && entry.current == 0)
    }
    for text in ["a ", "ac ", "abx ", "zzzz", "ac1", "acT", "ac."] {
        typeLetters(text, into: &entry)
        #expect(entry.invalid && entry.prefix.isEmpty)
        #expect(entry.enteredCount == 0 && entry.expandedWords() == nil)
    }
    typeLetters("ab", into: &entry)
    entry.update("a")
    typeLetters("ct", into: &entry)
    #expect(entry.current == 0 && !entry.invalid)
    entry.update("action")
    #expect(entry.invalid && entry.enteredCount == 0)
    typeLetters("act ", into: &entry)
    typeLetters("acti", into: &entry)
    #expect(!entry.invalid && entry.current == 2)
    entry.edit(0)
    typeLetters("acti", into: &entry)
    #expect(entry.current == 2 && entry.enteredCount == 2)
    #expect(entry.expandedWords() == nil)
}

private let recovering = LocalAgentEnrollment(
    stage: .recover, target: nil, network: "chipnet", review: nil, consentRecorded: false,
    update: nil, detail: nil, publicMainnet: nil, fundingAddress: nil
)

@Test(arguments: [false, true])
func recoveryEntrySubmitsEveryExpandedWordInOrderOnlyOnExplicitVerification(withPassphrase: Bool) throws {
    let list = try #require(RecoveryWordList.english)
    var form = LocalEnrollmentForm()
    form.showConfirmation(true)
    let seed = withPassphrase ? "  test-e\u{301}  " : ""
    form.seed = seed
    form.vault = "disposable"
    var expected = Array(list.words.prefix(24))
    for word in expected {
        let early = form.takeRequest(for: recovering)
        #expect(early == nil)
        enter(word, into: &form.entry)
    }
    #expect(form.canContinue(.verify))
    #expect(!LocalEnrollmentPage(recovering, form: form).allowsReturn)
    for (position, replacement) in [(6, "act"), (23, "action")] {
        form.entry.edit(position)
        #expect(form.entry.current == position && form.entry.prefix.isEmpty)
        #expect(!form.canContinue(.verify) && form.entry.expandedWords() == nil)
        typeLetters("zzzz", into: &form.entry)
        #expect(form.entry.invalid && form.entry.current == position)
        expected[position] = replacement
        enter(replacement, into: &form.entry)
        #expect(form.entry.isComplete)
    }
    form.vault = ""
    #expect(!form.canContinue(.verify))
    form.vault = "disposable"
    let pending = form.takeRequest(for: recovering)
    let request = try #require(pending)
    #expect(request.action == "local_enrollment_verify")
    let exact = request.fields == ["vault": "disposable", "words": expected.joined(separator: " "), "seed": seed]
    #expect(exact)
    let sameBytes = request.fields["seed"]?.utf8.elementsEqual(seed.utf8)
    #expect(sameBytes == true)
    #expect(form.entry.current == 0 && form.entry.prefix.isEmpty && form.entry.expandedWords() == nil)
    #expect(form.vault.isEmpty && form.seed.isEmpty && form.words.isEmpty)
    #expect(LocalEnrollmentPage(recovering, form: form) == .verify)
    #expect(!form.canContinue(.verify))
}

@MainActor
@Test
func recoveryEntryClearingRejectsLateEditsAndReveals() {
    var form = LocalEnrollmentForm()
    let binding = Binding(get: { form }, set: { form = $0 })
    let pending = form.beginReveal()
    form.showConfirmation(true)
    let original = binding.currentInputs()
    original.wrappedValue.entry.update("a")
    #expect(!form.entry.prefix.isEmpty)
    typeLetters("ct ", into: &form.entry)
    typeLetters("ac", into: &form.entry)
    #expect(form.entry.enteredCount == 1 && !form.entry.prefix.isEmpty)
    form.vault = "disposable"
    form.seed = "fixture"
    form.clearSecrets()
    original.wrappedValue.entry.update("a")
    original.wrappedValue.vault = "late"
    form.reveal(RecoveryBackup(words: "display-only", network: "chipnet", path: "fixture", seedPassphrase: false),
                for: pending)
    #expect(form.entry.current == 0 && form.entry.prefix.isEmpty && !form.entry.invalid)
    #expect(form.vault.isEmpty && form.seed.isEmpty && form.backup == nil)

    typeLetters("acti", into: &form.entry)
    form.selectMethod(.full)
    #expect(form.entry.enteredCount == 0)
    let full = binding.currentInputs()
    full.wrappedValue.words = "fixture"
    form.selectMethod(.prefixes)
    full.wrappedValue.words = "late"
    #expect(form.words.isEmpty)
    typeLetters("act ", into: &form.entry)
    typeLetters("ac", into: &form.entry)
    form.showConfirmation(false)
    #expect(form.entry.current == 0 && form.entry.prefix.isEmpty)
    #expect(LocalEnrollmentPage(recovering, form: form) == .reveal)
}
