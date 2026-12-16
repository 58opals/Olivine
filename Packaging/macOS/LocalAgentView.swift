import SwiftUI

enum AddAgentRoute { case local, paired }

struct LocalAgentEnrollment: Decodable {
    enum Stage: String, Decodable {
        case create, recover, delegate, register, registered, upgrade, conflict, unavailable
    }

    struct Update: Decodable {
        let previous: String
        let replacement: String
        let previousVersion: String
        let replacementVersion: String
    }

    enum Funding: Equatable {
        case checking
        case ready(String)
    }

    let stage: Stage
    let target: String?
    let network: String?
    let review: String?
    let consentRecorded: Bool?
    let update: Update?
    let detail: String?
    let publicMainnet: Bool?
    let fundingAddress: String?

    var funding: Funding? {
        guard stage == .registered, network == "mainnet", publicMainnet == true else { return nil }
        guard let fundingAddress, !fundingAddress.isEmpty else { return .checking }
        return .ready(fundingAddress)
    }
}

// Only backup navigation is local. A wallet reply controls every other transition.
enum LocalEnrollmentPage {
    case check, create, reveal, backup, verify, allow, resume, register, registered, upgrade

    init(_ state: LocalAgentEnrollment?, form: LocalEnrollmentForm) {
        switch state?.stage {
        case .create: self = .create
        case .recover:
            if form.confirming { self = .verify }
            else { self = form.backup == nil ? .reveal : .backup }
        case .delegate: self = state?.consentRecorded == true ? .resume : .allow
        case .register: self = .register
        case .registered: self = .registered
        case .upgrade: self = state?.update == nil ? .check : .upgrade
        case .conflict, .unavailable, nil: self = .check
        }
    }

    var step: Int? {
        switch self {
        case .create: 1
        case .reveal, .backup, .verify: 2
        case .allow, .resume, .register, .registered: 3
        case .check, .upgrade: nil
        }
    }

    var title: String {
        switch self {
        case .check: "Local Client"
        case .create: "Create Wallet"
        case .reveal, .backup: "Back Up Wallet"
        case .verify: "Check Recovery Words"
        case .allow: "Allow Access"
        case .resume: "Resume Activation"
        case .register: "Finish Registration"
        case .registered: "Wallet Registered"
        case .upgrade: "Review Wallet Upgrade"
        }
    }

    var actionTitle: String {
        switch self {
        case .check: "Check Again"
        case .create: "Create Wallet"
        case .reveal: "Show Words"
        case .backup: "Continue"
        case .verify: "Verify Recovery"
        case .allow: "Allow Spending"
        case .resume: "Resume Activation"
        case .register: "Retry Registration"
        case .registered: "Done"
        case .upgrade: "Approve Upgrade"
        }
    }

    var allowsReturn: Bool {
        self == .backup || self == .registered
    }
}

struct LocalEnrollmentForm {
    enum Method { case prefixes, full }

    private(set) var method: Method = RecoveryWordList.english == nil ? .full : .prefixes
    private(set) var inputID = UUID()
    var entry = RecoveryWordEntry()
    var network = "mainnet"
    var review = "full-delegation"
    var path = ""
    var vault = ""
    var confirmation = ""
    var seed = ""
    var seedConfirmation = ""
    var words = ""
    private(set) var backup: RecoveryBackup?
    private(set) var confirming = false
    private var revealRequest: UUID?

    var validLength: Bool { (16...1024).contains(vault.utf8.count) }
    var passwordsMatch: Bool { vault.utf8.elementsEqual(confirmation.utf8) }
    var passphrasesMatch: Bool { seed.utf8.elementsEqual(seedConfirmation.utf8) }
    private var fullWords: [Substring] { words.split(whereSeparator: \.isWhitespace) }
    var wordCount: Int { fullWords.count }

    var hasCompleteWords: Bool {
        let entered = fullWords
        guard entered.count == RecoveryWordEntry.count else { return false }
        // If the resource is unavailable, preserve direct secure re-entry for Rust.
        guard let list = RecoveryWordList.english else { return true }
        return words.utf8.allSatisfy { $0 < 128 } && entered.allSatisfy(list.contains)
    }

    func canContinue(_ page: LocalEnrollmentPage) -> Bool {
        switch page {
        case .create: validLength && passwordsMatch && passphrasesMatch
        case .reveal: !vault.isEmpty
        case .backup: backup != nil
        case .verify: confirming && !vault.isEmpty && (method == .prefixes ? entry.isComplete : hasCompleteWords)
        case .allow, .resume, .upgrade: !vault.isEmpty
        case .check, .register, .registered: true
        }
    }

    mutating func takeRequest(for state: LocalAgentEnrollment?) -> (action: String, fields: [String: String])? {
        let page = LocalEnrollmentPage(state, form: self)
        guard canContinue(page) else { return nil }
        defer { clearSecrets() }
        switch page {
        case .reveal, .backup, .registered: return nil
        case .check: return ("local_enrollment_status", [:])
        case .register: return ("local_enrollment_register", [:])
        case .create:
            return ("local_enrollment_create", [
                "network": network, "review": review, "path": path,
                "vault": vault, "confirmation": confirmation,
                "seed": seed, "seed-confirmation": seedConfirmation,
            ])
        case .verify:
            guard let copy = method == .prefixes ? entry.expandedWords() : words else { return nil }
            return ("local_enrollment_verify", ["vault": vault, "words": copy, "seed": seed])
        case .allow, .resume:
            var fields = ["vault": vault]
            if page == .allow { fields["consent"] = "yes" }
            return ("local_enrollment_activate", fields)
        case .upgrade:
            guard let update = state?.update else { return nil }
            return ("local_enrollment_upgrade", [
                "vault": vault, "previous": update.previous, "replacement": update.replacement,
            ])
        }
    }

    mutating func selectMethod(_ newMethod: Method) {
        guard method != newMethod else { return }
        clearSecrets()
        method = newMethod
    }

    mutating func clearSecrets() {
        inputID = UUID()
        entry = RecoveryWordEntry()
        vault = ""
        confirmation = ""
        seed = ""
        seedConfirmation = ""
        words = ""
        backup = nil
        revealRequest = nil
    }

    mutating func showConfirmation(_ show: Bool) {
        clearSecrets()
        confirming = show
    }

    mutating func beginReveal() -> UUID {
        clearSecrets()
        let request = UUID()
        revealRequest = request
        return request
    }

    mutating func reveal(_ words: RecoveryBackup, for request: UUID) {
        guard revealRequest == request, !confirming else { return }
        revealRequest = nil
        backup = words
    }
}

extension Binding where Value == LocalEnrollmentForm {
    // A field from a previous entry session must never write back after clearing.
    @MainActor
    func currentInputs() -> Self {
        let id = wrappedValue.inputID
        return Binding(get: { wrappedValue }, set: {
            guard wrappedValue.inputID == id else { return }
            wrappedValue = $0
        })
    }
}

struct AddAgentSheet: View {
    let session: WalletSession
    let copyStatus: ActivationCopyStatus?
    let finish: () -> Void

    @State private var canChooseRoute: Bool
    @State private var route: AddAgentRoute
    @State private var presentation = UUID()

    init(session: WalletSession, copyStatus: ActivationCopyStatus?, finish: @escaping () -> Void) {
        self.session = session
        self.copyStatus = copyStatus
        self.finish = finish
        let initial = session.initialAddAgentRoute
        _canChooseRoute = State(initialValue: initial == .local)
        _route = State(initialValue: initial)
    }

    var body: some View {
        VStack(alignment: .leading) {
            if let problem = session.monitorError ?? (session.isOpen ? nil : session.error) {
                HStack {
                    Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
                    Button("Retry Monitor", action: session.retryMonitor)
                        .disabled(session.isBusy)
                }
                .padding()
            }
            if canChooseRoute {
                Picker("Agent connection", selection: $route) {
                    Text("Local Client").tag(AddAgentRoute.local)
                    Text("Paired Installation").tag(AddAgentRoute.paired)
                }
                .pickerStyle(.segmented)
                .disabled(session.isBusy || !session.isOpen)
                .padding([.top, .horizontal])
            }
            switch route {
            case .local: LocalAgentView(session: session, presentation: presentation, finish: finish)
            case .paired: AddAgentView(session: session, copyStatus: copyStatus, finish: finish)
            }
        }
        .presentationSizing(.form.fitted(horizontal: false, vertical: route == .local))
        .onAppear { session.beginAddAgent(route, presentation: presentation) }
        .onChange(of: route) {
            presentation = UUID()
            session.beginAddAgent(route, presentation: presentation)
        }
        .onChange(of: session.isOpen) {
            if session.isOpen { session.beginAddAgent(route, presentation: presentation) }
        }
        .onDisappear { session.endAddAgent(presentation) }
    }
}

private struct LocalAgentView: View {
    let session: WalletSession
    let presentation: UUID
    let finish: () -> Void

    @Environment(\.scenePhase) private var scenePhase
    @State private var advanced = false
    @State private var submittedPage: LocalEnrollmentPage?
    @State private var form = LocalEnrollmentForm()

    private var state: LocalAgentEnrollment? { session.localEnrollment(for: presentation) }
    private var page: LocalEnrollmentPage { LocalEnrollmentPage(state, form: form) }
    private var error: String? {
        if state?.stage == .recover, let submittedPage, submittedPage != page { return nil }
        return session.addAgentError(for: presentation)
    }

    private var progressMessage: String {
        switch page {
        case .check: "Checking the local client…"
        case .create: form.network == "mainnet" ? "Checking the Mainnet starting block…" : "Creating the wallet…"
        case .reveal, .backup: "Opening the recovery vault…"
        case .verify: "Checking your offline copy…"
        case .allow, .resume: "Activating and registering the client…"
        case .register: "Registering the client…"
        case .registered: "Refreshing the monitor…"
        case .upgrade: "Upgrading the wallet…"
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Group {
                if page == .verify {
                    RecoveryWordEntryView(form: $form.currentInputs(), error: error)
                        .id(form.inputID)
                } else {
                    ViewThatFits(in: .vertical) {
                        content.fixedSize(horizontal: false, vertical: true)
                        ScrollView { content }
                    }
                }
            }
            .id(page)
            .disabled(session.isBusy || !session.isOpen)
            Divider()
            footer
        }
        .interactiveDismissDisabled(session.isBusy)
        .onChange(of: presentation) { form.showConfirmation(false) }
        .onChange(of: state?.stage) {
            submittedPage = nil
            form.showConfirmation(false)
        }
        .onChange(of: scenePhase) {
            if scenePhase != .active { form.clearSecrets() }
        }
        .onChange(of: session.isOpen) {
            if !session.isOpen { form.showConfirmation(false) }
        }
        .onDisappear { form.showConfirmation(false) }
    }

    private var header: some View {
        VStack(alignment: .leading) {
            HStack {
                Label(session.isBusy ? progressMessage : "Add Agent", systemImage: "person.badge.plus")
                Spacer()
                if let step = page.step { Text("Step \(step) of 3") }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            HStack {
                if page == .registered {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).accessibilityHidden(true)
                }
                Text(page.title).accessibilityAddTraits(.isHeader)
            }
            .font(.title2)
            if let step = page.step {
                ProgressView(value: session.isBusy ? nil : Double(step), total: 3)
                    .progressViewStyle(.linear)
                    .tint(.accentColor)
                    .accessibilityHidden(true)
            }
        }
        .padding([.horizontal, .top])
        .fixedSize(horizontal: false, vertical: true)
    }

    private var content: some View {
        VStack(alignment: .leading) {
            if state?.target != nil || state?.network != nil {
                let target = state?.target ?? "Local Client"
                ViewThatFits(in: .horizontal) {
                    HStack {
                        Label(target, systemImage: "desktopcomputer").fixedSize()
                        Spacer()
                        networkLabel.fixedSize()
                    }
                    VStack(alignment: .leading) {
                        Label(target, systemImage: "desktopcomputer")
                        networkLabel
                    }
                }
            }
            if let error {
                status(error, symbol: "exclamationmark.circle.fill", color: .red)
            } else if let detail = state?.detail {
                status(detail, symbol: "exclamationmark.triangle.fill", color: .orange)
            }
            switch page {
            case .check:
                if !session.isBusy && error == nil && state?.detail == nil && session.isOpen {
                    Text("Check the local client to continue setup.")
                }
            case .create: createWallet
            case .reveal, .backup: backupWallet
            case .verify: EmptyView()
            case .allow, .resume: allowAccess
            case .register:
                Text("The wallet is saved. Retry to finish setting up the same wallet and its monitor.")
            case .registered: completion
            case .upgrade:
                if let update = state?.update { upgradeForm(update) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
    }

    @ViewBuilder
    private var networkLabel: some View {
        if let name = page == .create ? form.network : state?.network {
            Text(networkTitle(name)).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var createWallet: some View {
        Text("Create a dedicated wallet for clients under this trusted Mac login.")
        GroupBox {
            VStack(alignment: .leading) {
                Grid(alignment: .leading) {
                    vaultRow
                    secureRow("Confirm password", text: $form.confirmation)
                }
                Divider()
                passwordFeedback
            }
            .padding(.horizontal)
        }
        GroupBox {
            VStack(alignment: .leading) {
                Picker("Network", selection: $form.network) {
                    Text("Mainnet").tag("mainnet")
                    Text("Chipnet").tag("chipnet")
                }
                if form.network == "mainnet" {
                    Text("Olivine checks a starting block with public BCH peers before creating the wallet.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Divider()
                Picker("Wallet payment review", selection: $form.review) {
                    Text("Full delegation").tag("full-delegation")
                    Text("Require owner review").tag("owner")
                }
                Text("This policy is separate from the client’s conversation preferences.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            .padding(.horizontal)
        }
        sharingScope
        DisclosureGroup("Advanced Recovery Options", isExpanded: $advanced) {
            VStack(alignment: .leading) {
                Text("Keep all 24 words and any BIP39 passphrase in your offline backup.")
                Grid(alignment: .leading) {
                    secureRow("BIP39 passphrase (optional)", text: $form.seed)
                    secureRow("Confirm passphrase", text: $form.seedConfirmation)
                }
                TextField("Hardened account path (optional)", text: $form.path)
            }
            .padding(.top)
        }
        if !form.passphrasesMatch {
            status("BIP39 passphrases differ", symbol: "exclamationmark.circle.fill", color: .red)
        } else if !form.seed.isEmpty {
            status("BIP39 passphrases match", symbol: "checkmark.circle.fill", color: .green)
        } else if advanced {
            status("No BIP39 passphrase", symbol: "info.circle", color: .secondary)
        }
    }

    @ViewBuilder
    private var passwordFeedback: some View {
        if !form.validLength || form.confirmation.isEmpty {
            status("Use 16 to 1,024 UTF-8 bytes for the vault password.", symbol: "info.circle", color: .secondary)
        } else if form.passwordsMatch {
            status("Passwords match", symbol: "checkmark.circle.fill", color: .green)
        } else {
            status("Passwords differ", symbol: "exclamationmark.circle.fill", color: .red)
        }
    }

    @ViewBuilder
    private var backupWallet: some View {
        Text("Write down all 24 words in order, the network and the account path. Keep your copy private and offline.")
        if let backup = form.backup {
            let words = backup.words.split(whereSeparator: \.isWhitespace)
            if RecoveryWordList.english != nil {
                Text("Write each word in full. You can type just the bold letters to check your copy.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            GroupBox {
                ViewThatFits(in: .horizontal) {
                    wordGrid(words, columns: 4)
                    wordGrid(words, columns: 3)
                    wordGrid(words, columns: 2)
                    wordGrid(words, columns: 1)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical)
            }
            .privacySensitive()
            .textSelection(.disabled)
            detail("Network", value: backup.network.capitalized)
            detail("Account path", value: backup.path)
            Text(backup.seedPassphrase
                 ? "Keep the exact BIP39 passphrase you chose with your offline instructions."
                 : "Leave the BIP39 passphrase empty.")
                .foregroundStyle(.secondary)
            Button("Hide Recovery Words") { form.clearSecrets() }
        } else {
            GroupBox {
                VStack(alignment: .leading) {
                    Label("Show the words only when no one else can see your screen.", systemImage: "eye.slash")
                    passwordField
                }
                .padding(.horizontal)
            }
            Button("I Already Have an Offline Copy") { form.showConfirmation(true) }
        }
    }

    private func wordGrid(_ words: [Substring], columns: Int) -> some View {
        Grid(alignment: .leading) {
            ForEach(0..<((words.count + columns - 1) / columns), id: \.self) { row in
                GridRow {
                    ForEach(0..<columns, id: \.self) { column in
                        let index = row * columns + column
                        if index < words.count {
                            HStack {
                                Text("\(index + 1)").monospacedDigit().foregroundStyle(.secondary)
                                let word = words[index]
                                if RecoveryWordList.english != nil {
                                    Text("\(Text(word.prefix(4)).bold())\(word.dropFirst(4))")
                                } else {
                                    Text(word)
                                }
                            }
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
            }
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    @ViewBuilder
    private var allowAccess: some View {
        if page == .resume {
            status("Spending consent recorded", symbol: "checkmark.circle.fill", color: .green)
        }
        GroupBox {
            VStack(alignment: .leading) {
                Label {
                    Text("Spending access").font(.headline)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                Text("Every chat, app, editor or command-line tool using this registration under your Mac login can spend the full eligible balance, including future deposits.")
                Text("Separate client profiles have their own settings and registrations.")
                    .font(.callout).foregroundStyle(.secondary)
                Text("Revoking the grant blocks this registration. Copied account keys and equivalent access under the same login can still allow spending.")
                    .foregroundStyle(.secondary)
                Divider()
                paymentReview
                if state?.review == "full-delegation" {
                    Text("Full delegation allows payments without another approval.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal)
        }
        if page == .allow {
            Text("Olivine registers this client after you allow spending.")
        }
        if state?.publicMainnet == true {
            Text("Olivine will verify the wallet and monitor over public Mainnet peers before showing a receive address.")
                .foregroundStyle(.secondary)
        }
        passwordField
    }

    @ViewBuilder
    private var completion: some View {
        GroupBox {
            VStack(alignment: .leading) {
                paymentReview
                Divider()
                switch state?.funding {
                case .checking:
                    HStack {
                        ProgressView().controlSize(.small)
                        Text("Verifying Mainnet and the saved receive request…")
                    }
                    Text("Wait for Ready to Receive before funding this wallet.")
                        .foregroundStyle(.secondary)
                case let .ready(address):
                    status("Ready to Receive", symbol: "checkmark.circle.fill", color: .green)
                    Text(address).textSelection(.enabled)
                case nil:
                    Label("This wallet is offline and not ready to fund.", systemImage: "network.slash")
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal)
        }
        Text("Find this account in the sidebar.").foregroundStyle(.secondary)
    }

    @ViewBuilder
    private func upgradeForm(_ update: LocalAgentEnrollment.Update) -> some View {
        GroupBox {
            VStack(alignment: .leading) {
                detail("Selected version", value: update.previousVersion)
                detail("Replacement version", value: update.replacementVersion)
                Divider()
                Text("Replacement SHA-256").foregroundStyle(.secondary)
                Text(update.replacement).font(.body.monospaced())
            }
            .padding(.horizontal)
        }
        Text("The wallet and registration stay the same. Reconnect open client sessions after upgrading.")
        passwordField
    }

    private var passwordField: some View {
        Grid(alignment: .leading) { vaultRow }
    }

    private var vaultRow: some View {
        secureRow("Vault password", text: $form.vault)
    }

    private var sharingScope: some View {
        Text("Other chats and desktop, command-line, and editor clients can use the same registration under this login. Separate client profiles have their own settings and registrations.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private var paymentReview: some View {
        if let review = state?.review {
            detail("Wallet payment review", value: review == "owner" ? "Owner review" : "Full delegation")
        }
    }

    private func detail(_ label: LocalizedStringKey, value: String) -> some View {
        LabeledContent(label) {
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
    }

    private func status(_ text: String, symbol: String, color: Color) -> some View {
        Label {
            Text(text).foregroundStyle(.secondary)
        } icon: {
            Image(systemName: symbol).foregroundStyle(color)
        }
        .font(.callout)
    }

    private var footer: some View {
        ViewThatFits(in: .horizontal) {
            HStack {
                cancel
                Spacer()
                back
                primary
            }
            VStack(alignment: .trailing) {
                HStack {
                    cancel
                    Spacer()
                    back
                }
                primary
            }
        }
        .buttonSizing(.flexible)
        .fixedSize(horizontal: false, vertical: true)
        .padding()
        .background(.bar)
        .disabled(session.isBusy)
    }

    private func navigationLabel(_ title: String) -> some View {
        ZStack {
            // Share the widest ordinary action across steps, including the three-button row.
            Text(LocalEnrollmentPage.allow.actionTitle).hidden().accessibilityHidden(true)
            Text(LocalEnrollmentPage.verify.actionTitle).hidden().accessibilityHidden(true)
            Text(page.actionTitle).hidden().accessibilityHidden(true)
            Text(title)
        }
        .fixedSize()
    }

    @ViewBuilder
    private var cancel: some View {
        if page != .registered {
            Button(role: .cancel, action: close) { navigationLabel("Cancel") }
                .keyboardShortcut(.cancelAction)
                .fixedSize()
        }
    }

    @ViewBuilder
    private var back: some View {
        if page == .verify {
            Button { form.showConfirmation(false) } label: { navigationLabel("Back") }
                .fixedSize()
        }
    }

    private var primary: some View {
        let current = page
        return Button {
            advance(from: current)
        } label: {
            navigationLabel(current.actionTitle)
        }
        .buttonStyle(.borderedProminent)
        .fixedSize()
        .keyboardShortcut(current.allowsReturn ? .defaultAction : nil)
        .disabled(!session.isOpen || !form.canContinue(current))
    }

    private func close() {
        guard !session.isBusy else { return }
        form.showConfirmation(false)
        if page == .registered { session.retryMonitor() }
        finish()
    }

    private func reveal() {
        let vault = form.vault
        let request = form.beginReveal()
        session.showLocalEnrollmentWords(vault: vault, presentation: presentation) { words in
            if page == .reveal && scenePhase == .active { form.reveal(words, for: request) }
        }
    }

    private func advance(from current: LocalEnrollmentPage) {
        guard current == page, session.isOpen, !session.isBusy, form.canContinue(current) else { return }
        submittedPage = current
        switch current {
        case .reveal: reveal()
        case .backup: form.showConfirmation(true)
        case .registered: close()
        default:
            if let request = form.takeRequest(for: state) {
                session.send(request.action, request.fields)
            }
        }
    }
}

func secureRow(_ title: LocalizedStringKey, text: Binding<String>) -> some View {
    GridRow {
        Text(title).accessibilityHidden(true)
        SecureField(title, text: text, prompt: Text(""))
            .labelsHidden()
            .accessibilityValue(text.wrappedValue.isEmpty ? "Empty" : "Private entry")
            .privacySensitive()
            .autocorrectionDisabled()
            .textContentType(nil)
            .writingToolsBehavior(.disabled)
    }
}
