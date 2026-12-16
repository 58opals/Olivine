import SwiftUI

struct RecoveryWordEntryView: View {
    @Binding var form: LocalEnrollmentForm
    let error: String?

    @FocusState private var typing: Bool

    private var current: Int? { form.entry.current }

    var body: some View {
        VStack(alignment: .leading) {
            if RecoveryWordList.english != nil {
                Picker("Recovery entry", selection: Binding(
                    get: { form.method },
                    set: { form.selectMethod($0) }
                )) {
                    Text("First 4 Letters").tag(LocalEnrollmentForm.Method.prefixes)
                    Text("Full Words").tag(LocalEnrollmentForm.Method.full)
                }
                .pickerStyle(.segmented)
                .accessibilityHint("Switching methods clears all entries.")
                .help("Switching methods clears all entries.")
            }
            if form.method == .prefixes { inputRow }
            feedback
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding([.horizontal, .top])
        .fixedSize(horizontal: false, vertical: true)

        ViewThatFits(in: .vertical) {
            details.fixedSize(horizontal: false, vertical: true)
            ScrollViewReader { scroll in
                ScrollView { details }
                    .defaultScrollAnchor(listAnchor, for: .initialOffset)
                    .onScrollGeometryChange(for: CGSize.self) { $0.containerSize } action: { _, _ in
                        showCurrent(in: scroll)
                    }
                    .onChange(of: current) { showCurrent(in: scroll) }
            }
        }
        .onChange(of: current) { previous, next in
            if next == nil { typing = false }
            else if previous == nil { typing = true }
        }
    }

    private var listAnchor: UnitPoint {
        guard form.method == .prefixes else { return .top }
        guard let current else { return .bottom }
        return UnitPoint(x: UnitPoint.center.x, y: CGFloat(current) / CGFloat(RecoveryWordEntry.count - 1))
    }

    private func showCurrent(in scroll: ScrollViewProxy) {
        if form.method == .prefixes, current != nil {
            scroll.scrollTo("word-grid", anchor: listAnchor)
        } else {
            scroll.scrollTo("vault-fields", anchor: .top)
        }
    }

    private var inputRow: some View {
        HStack {
            ZStack(alignment: .leading) {
                Text("Word 24 of 24").hidden().accessibilityHidden(true)
                if let current {
                    Text("Word \(current + 1) of 24")
                } else {
                    Text("24 entered")
                }
            }
            .font(.headline)
            .monospacedDigit()
            .accessibilityHidden(current != nil)
            SecureField("Recovery word", text: Binding(
                get: { form.entry.prefix },
                set: { form.entry.update($0) }
            ), prompt: Text(current == nil ? "Select a number to edit" : "First four letters"))
            .privacySensitive()
            .autocorrectionDisabled()
            .textContentType(nil)
            .writingToolsBehavior(.disabled)
            .focused($typing)
            .onAppear { if current != nil { typing = true } }
            .disabled(current == nil)
            .accessibilityLabel(current.map { "Word \($0 + 1) of 24" } ?? "All 24 words entered")
            .accessibilityValue(form.entry.prefix.isEmpty ? "Empty" : "Private entry")
            .accessibilityHint("Type four letters, or three letters followed by Space. The next word starts automatically.")
        }
    }

    private var guidance: String {
        if form.method == .full {
            return "Use your offline copy to verify the wallet.\nEnter all 24 words in order, separated by spaces."
        }
        if current == nil {
            return "Enter the vault password and any BIP39 passphrase.\nChoose Verify Recovery to check your offline copy."
        }
        return "Use your copy. Type four letters, or three then Space.\nEntry advances automatically. Select a number to edit."
    }

    @ViewBuilder
    private var feedback: some View {
        let hint = Label(guidance, systemImage: "info.circle")
            .font(.callout)
            .foregroundStyle(.secondary)
        if let problem {
            ZStack(alignment: .leading) {
                hint.hidden().accessibilityHidden(true)
                failure(problem)
            }
        } else {
            hint
        }
    }

    private var problem: String? {
        if form.entry.invalid {
            return "Word not entered. Retype lowercase letters one at a time, or choose Full Words."
        }
        if form.method == .full, form.wordCount == RecoveryWordEntry.count, !form.hasCompleteWords {
            return "Enter each word in full, in lowercase, separated by spaces."
        }
        guard form.entry.enteredCount == 0, form.entry.prefix.isEmpty, form.words.isEmpty else { return nil }
        return error.map { "Verification failed. \($0)" }
    }

    private func failure(_ message: String) -> some View {
        Label {
            Text(message)
        } icon: {
            Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red)
        }
        .font(.callout)
    }

    private var details: some View {
        VStack(alignment: .leading) {
            if form.method == .prefixes {
                GroupBox {
                    ViewThatFits(in: .horizontal) {
                        grid(columns: 4)
                        grid(columns: 3)
                        grid(columns: 2)
                        grid(columns: 1)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical)
                }
                .id("word-grid")
            }
            GroupBox {
                VStack(alignment: .leading) {
                    Grid(alignment: .leading) {
                        secureRow("Vault password", text: $form.vault)
                        if form.method == .full {
                            secureRow("24 recovery words", text: $form.words)
                        }
                        secureRow("BIP39 passphrase", text: $form.seed)
                    }
                    if form.method == .full {
                        Divider()
                        Label("\(form.wordCount) of 24 words entered", systemImage: "list.number")
                            .monospacedDigit()
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal)
            }
            .id("vault-fields")
            Text("Enter the exact BIP39 passphrase you chose. Leave it empty if you didn’t use one.")
                .font(.callout).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
    }

    private func grid(columns: Int) -> some View {
        Grid(alignment: .leading) {
            ForEach(0..<(RecoveryWordEntry.count / columns), id: \.self) { row in
                GridRow {
                    ForEach(0..<columns, id: \.self) { column in
                        let position = row * columns + column
                        cell(position)
                    }
                }
            }
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    @ViewBuilder
    private func cell(_ position: Int) -> some View {
        let active = position == current
        let entered = position < form.entry.enteredCount
        let item = HStack {
            Text("\(position + 1)").monospacedDigit()
            ZStack {
                Text("••••").hidden().accessibilityHidden(true)
                if active {
                    Image(systemName: "arrow.right.circle.fill").foregroundStyle(.tint)
                } else {
                    Text(entered ? "••••" : "—")
                }
            }
        }
        .padding(.horizontal)
        .contentShape(.rect)
        if entered {
            Button {
                form.entry.edit(position)
                typing = true
            } label: { item }
            .buttonStyle(.plain)
            .accessibilityLabel("Word \(position + 1)")
            .accessibilityValue(active ? "Replacing" : "Entered")
            .accessibilityHint("Replace this word.")
        } else {
            item.foregroundStyle(.secondary)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Word \(position + 1)")
                .accessibilityValue(active ? "Current" : "Empty")
        }
    }
}
