import Foundation

/// Public vocabulary only. The displayed backup never participates in completion.
struct RecoveryWordList: Sendable {
    static let english: RecoveryWordList? = {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: "english", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return RecoveryWordList(text)
    }()

    let words: [String]
    private let indices: [String: Int]

    init?(_ text: String) {
        guard text.last == "\n" else { return nil }
        let words = text.dropLast().split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard words.count == 2048 else { return nil }
        var indices: [String: Int] = [:]
        for (index, word) in words.enumerated() {
            guard (3...8).contains(word.utf8.count), word.utf8.allSatisfy({ (97...122).contains($0) }),
                  index == 0 || words[index - 1] < word,
                  indices.updateValue(index, forKey: String(word.prefix(4))) == nil else { return nil }
        }
        self.words = words
        self.indices = indices
    }

    func index(for key: String) -> Int? { indices[key] }

    func contains(_ word: Substring) -> Bool {
        guard let index = indices[String(word.prefix(4))] else { return false }
        return words[index].utf8.elementsEqual(word.utf8)
    }
}

/// A single, masked field advances on exactly four letters or three letters and a space.
struct RecoveryWordEntry {
    static let count = 24

    private var indices: [Int] = []
    private var editing: Int?
    private(set) var prefix = ""
    private(set) var invalid = false

    var current: Int? {
        if let editing { return editing }
        return indices.count < Self.count ? indices.count : nil
    }

    var enteredCount: Int { indices.count }
    var isComplete: Bool { current == nil && prefix.isEmpty && !invalid }

    func expandedWords() -> String? {
        guard isComplete, let list = RecoveryWordList.english else { return nil }
        return indices.map { list.words[$0] }.joined(separator: " ")
    }

    mutating func edit(_ position: Int) {
        guard indices.indices.contains(position) else { return }
        prefix = ""
        invalid = false
        editing = position
    }

    mutating func update(_ text: String) {
        guard current != nil, let list = RecoveryWordList.english else { return }
        if text == prefix { return }
        if prefix.utf8.starts(with: text.utf8) {
            prefix = text
            invalid = false
            return
        }

        // A bulk edit is never truncated or split across positions.
        guard text.utf8.count == prefix.utf8.count + 1, text.utf8.starts(with: prefix.utf8),
              text.utf8.count <= 4, let last = text.utf8.last,
              (97...122).contains(last) || (last == 32 && prefix.utf8.count == 3) else {
            prefix = ""
            invalid = true
            return
        }
        invalid = false
        if text.utf8.count < 4 {
            prefix = text
            return
        }
        let key = last == 32 ? prefix : text
        guard let index = list.index(for: key) else {
            prefix = ""
            invalid = true
            return
        }
        if let editing {
            indices[editing] = index
            self.editing = nil
        } else {
            indices.append(index)
        }
        prefix = ""
    }
}
