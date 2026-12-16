import SwiftUI
import UniformTypeIdentifiers

enum MonitorPane: String, CaseIterable {
    case activity = "Activity", account = "Account", recovery = "Recovery"
}

enum MonitorSheet: Hashable, Identifiable {
    case addAgent
    case management(MonitorManagementRoute)

    var id: Self { self }
}

struct MonitorWindowNavigation {
    var sheet: MonitorSheet?
    var pane = MonitorPane.activity
    var browsing = ActivityBrowsing()
}

struct MonitorBadge {
    private static let symbols = [
        "paperplane.fill", "eyeglasses", "books.vertical.fill", "music.note",
        "sun.max.fill", "person.crop.circle", "moon.stars.fill", "leaf.fill",
        "sparkles", "bolt.fill", "flag.fill", "star.fill", "umbrella.fill",
        "mountain.2.fill", "globe", "ferry.fill",
    ]

    let symbol: String

    init(accountID: String) {
        let hash = accountID.utf8.reduce(UInt64(0xcbf29ce484222325)) { ($0 ^ UInt64($1)) &* 0x100000001b3 }
        symbol = Self.symbols[Int(hash % UInt64(Self.symbols.count))]
    }
}

enum MonitorSymbolColor: String, CaseIterable, Codable, Identifiable {
    case red, orange, green, teal, blue, indigo, purple, pink

    var id: Self { self }
    var title: String { rawValue.capitalized }

    var color: Color {
        switch self {
        case .red: .red
        case .orange: .orange
        case .green: .green
        case .teal: .teal
        case .blue: .blue
        case .indigo: .indigo
        case .purple: .purple
        case .pink: .pink
        }
    }
}

struct MonitorSymbolAssignment: Codable, Equatable {
    let color: MonitorSymbolColor
    let automatic: Bool

    var choice: MonitorSymbolColor? { automatic ? nil : color }
    var title: String { automatic ? "Automatic (\(color.title))" : color.title }
}

struct MonitorSymbolPreferences {
    private let accountIDs: Set<String>
    private(set) var assignments: [String: MonitorSymbolAssignment]
    let needsSaving: Bool

    init(accountIDs: Set<String>, saved: Data = Data()) {
        self.accountIDs = accountIDs
        assignments = (try? JSONDecoder().decode([String: MonitorSymbolAssignment].self, from: saved)) ?? [:]
        let newIDs = accountIDs.subtracting(assignments.keys).sorted()
        needsSaving = !newIDs.isEmpty
        for id in newIDs { choose(nil, for: id) }
    }

    mutating func choose(_ color: MonitorSymbolColor?, for id: String) {
        guard accountIDs.contains(id) else { return }
        let others = accountIDs.subtracting([id])
        let uses = Dictionary(grouping: others.compactMap { assignments[$0]?.color }, by: { $0 }).mapValues(\.count)
        let symbol = MonitorBadge(accountID: id).symbol
        let matchingSymbolColors = Set(others.filter { MonitorBadge(accountID: $0).symbol == symbol }
            .compactMap { assignments[$0]?.color })
        let automatic = MonitorSymbolColor.allCases.min { left, right in
            let leftCount = uses[left] ?? 0
            let rightCount = uses[right] ?? 0
            if leftCount != rightCount { return leftCount < rightCount }
            return !matchingSymbolColors.contains(left) && matchingSymbolColors.contains(right)
        } ?? .red
        assignments[id] = MonitorSymbolAssignment(color: color ?? automatic, automatic: color == nil)
    }

    func assignment(for id: String) -> MonitorSymbolAssignment {
        assignments[id] ?? MonitorSymbolAssignment(color: .red, automatic: true)
    }

    func encoded() -> Data? {
        try? JSONEncoder().encode(assignments)
    }
}

private struct MonitorSidebarSymbol: View {
    let id: String
    let color: MonitorSymbolColor
    let selected: Bool
    @Environment(\.backgroundProminence) private var prominence

    var body: some View {
        let image = Image(systemName: MonitorBadge(accountID: id).symbol)
        if selected && prominence == .increased {
            image
        } else {
            image.foregroundStyle(color.color)
        }
    }
}

private struct MonitorSymbolMenu: View {
    let assignment: MonitorSymbolAssignment
    let choose: @MainActor @Sendable (MonitorSymbolColor?) -> Void

    var body: some View {
        Menu {
            Picker("Symbol Color", selection: Binding(get: { assignment.choice }, set: choose)) {
                Label("Automatic", systemImage: "circle.lefthalf.filled")
                    .tint(assignment.color.color)
                    .tag(nil as MonitorSymbolColor?)
                ForEach(MonitorSymbolColor.allCases) { color in
                    Label(color.title, systemImage: "circle.fill")
                        .tint(color.color)
                        .tag(Optional(color))
                }
            }
            .pickerStyle(.palette)
        } label: {
            Label {
                Text(assignment.title)
            } icon: {
                Image(systemName: "circle.fill").foregroundStyle(assignment.color.color)
            }
            .labelStyle(.titleAndIcon)
        }
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityLabel("Symbol Color")
        .accessibilityValue(assignment.title)
    }
}

struct MonitorHeader<Subtitle: View, Accessory: View>: View {
    let title: String
    let systemImage: String
    let tint: Color
    let subtitle: Subtitle
    let accessory: Accessory

    init(
        _ title: String, systemImage: String, tint: Color = .primary,
        @ViewBuilder subtitle: () -> Subtitle, @ViewBuilder accessory: () -> Accessory
    ) {
        self.title = title
        self.systemImage = systemImage
        self.tint = tint
        self.subtitle = subtitle()
        self.accessory = accessory()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack {
                heading
                Spacer()
                accessory
            }
            VStack(alignment: .leading) {
                heading
                accessory
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding()
        .accessibilityHeading(.h1)
    }

    private var heading: some View {
        HStack {
            Image(systemName: systemImage)
                .font(.largeTitle.weight(.medium))
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            VStack(alignment: .leading) {
                Text(verbatim: title).font(.largeTitle.bold())
                subtitle.foregroundStyle(.secondary)
            }
        }
    }
}

struct PlatformMarker: View {
    let platform: String

    var body: some View {
        Text(verbatim: "[\(platform)]")
            .font(.caption)
            .foregroundStyle(.tertiary)
            .accessibilityLabel(Text("Platform \(platform)"))
    }
}

private enum MonitorDestination: Hashable {
    case allActivity, account(String)
}

struct MonitorWindow: View {
    @Bindable var session: WalletSession
    @Binding var navigation: MonitorWindowNavigation
    @AppStorage("lastMonitor") private var lastMonitor = ""
    @AppStorage("monitorSymbolColors") private var savedSymbolColors = Data()
    @State private var restoredSelection = false
    @State private var showsPaneTabs = false
    @State private var activationCopy: ActivationCopyStatus?

    // Below this detail width macOS can move the Activity controls into toolbar overflow.
    private nonisolated static let paneTabsMinimumDetailWidth: CGFloat = 512
    nonisolated static let minimumDetailWidth: CGFloat = 440

    var body: some View {
        let accounts = session.allActivity?.accounts ?? []
        let ids = Set(accounts.map(\.id)).union(session.monitor.map { [$0.name] } ?? [])
        let colors = MonitorSymbolPreferences(accountIDs: ids, saved: savedSymbolColors)
        NavigationSplitView {
            sidebar(accounts, colors: colors)
                .navigationSplitViewColumnWidth(min: 200, ideal: 240, max: 320)
        } detail: {
            VStack(alignment: .leading, spacing: 0) {
                if navigation.sheet != .addAgent, session.monitor != nil || session.allActivity != nil,
                   let error = session.error {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                        .padding()
                }
                ForEach(session.notices, id: \.self) { notice in
                    Text(notice).padding()
                }
                detail(colors: colors)
            }
            .frame(minWidth: Self.minimumDetailWidth, maxWidth: .infinity, maxHeight: .infinity)
            .onGeometryChange(for: Bool.self) { geometry in
                geometry.size.width >= Self.paneTabsMinimumDetailWidth
            } action: { showsPaneTabs = $0 }
            .navigationTitle(session.monitor?.title ?? "All Activity")
            .navigationSubtitle(subtitle)
            .toolbar {
                if session.monitor != nil, showsPaneTabs {
                    ToolbarItem(id: "account-view-tabs", placement: .principal) {
                        Picker("Account View", selection: $navigation.pane) { paneChoices }
                            .pickerStyle(.tabs)
                    }
                    .visibilityPriority(.high)
                } else if session.monitor != nil {
                    ToolbarItem(id: "account-view", placement: .principal) { paneMenu }
                        .visibilityPriority(.high)
                }
            }
        }
        .sheet(item: $navigation.sheet, content: sheet)
        .onChange(of: ids, initial: true) {
            if colors.needsSaving, let encoded = colors.encoded() { savedSymbolColors = encoded }
        }
        .onChange(of: navigation.sheet) {
            if navigation.sheet != nil {
                navigation.browsing.endSearch()
                navigation.browsing.dismissTransactionDetails()
                session.lockRecovery()
            }
            if navigation.sheet == .addAgent {
                activationCopy = nil
            }
        }
        .onChange(of: navigation.pane) {
            navigation.browsing.endSearch()
            navigation.browsing.dismissTransactionDetails()
            if navigation.pane != .recovery { session.lockRecovery() }
        }
        .onChange(of: session.enrollmentCopy) {
            guard let record = session.takeEnrollmentCopy(), navigation.sheet == .addAgent else { return }
            activationCopy = copyActivationMessage(record)
        }
        .onChange(of: session.allActivity != nil && !session.isBusy && navigation.sheet == nil, initial: true) {
            guard navigation.sheet == nil, !session.isBusy, !restoredSelection,
                  let activity = session.allActivity else { return }
            restoredSelection = true
            if session.monitor == nil && activity.accounts.contains(where: { $0.id == lastMonitor }) {
                session.send("monitor_open", ["name": lastMonitor])
            }
        }
        .onChange(of: session.monitor?.name, initial: true) {
            navigation.pane = .activity
            navigation.browsing = ActivityBrowsing()
            session.lockRecovery()
            if let name = session.monitor?.name { lastMonitor = name }
        }
        .onChange(of: session.isOpen) {
            if !session.isOpen { restoredSelection = false }
        }
        .task(id: session.isOpen) { await session.followSession() }
    }

    private var subtitle: String {
        if let monitor = session.monitor { return networkTitle(monitor.network) }
        guard let activity = session.allActivity else { return "" }
        let count = activity.accounts.count
        let label = count == 1 ? "1 account" : "\(count.formatted()) accounts"
        return activity.networks.count == 1 && count > 0
            ? "\(label) · \(networkTitle(activity.networks[0].network))" : label
    }

    private var selection: Binding<MonitorDestination?> {
        Binding {
            session.monitor.map { .account($0.name) } ?? .allActivity
        } set: { destination in
            if let destination { select(destination) }
        }
    }

    private func sidebar(_ accounts: [AllMonitorActivity.Account], colors: MonitorSymbolPreferences) -> some View {
        let duplicates = Dictionary(grouping: accounts, by: \.title)
        return List(selection: selection) {
            Section {
                NavigationLink(value: MonitorDestination.allActivity) {
                    Label("All Activity", systemImage: "list.bullet")
                }
            }
            .listSectionSeparator(accounts.isEmpty ? .hidden : .visible, edges: .bottom)
            if !accounts.isEmpty {
                Section {
                    ForEach(accounts) { account in
                        let duplicate = (duplicates[account.title]?.count ?? 0) > 1
                        NavigationLink(value: MonitorDestination.account(account.id)) {
                            Label {
                                ViewThatFits(in: .horizontal) {
                                    HStack {
                                        accountName(account, duplicate: duplicate)
                                        if let platform = account.platform { PlatformMarker(platform: platform) }
                                    }
                                    .fixedSize(horizontal: true, vertical: false)
                                    accountName(account, duplicate: duplicate)
                                }
                            } icon: {
                                MonitorSidebarSymbol(id: account.id, color: colors.assignment(for: account.id).color,
                                                     selected: session.monitor?.name == account.id)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .accessibilityLabel("Monitored Accounts")
        .navigationTitle("Olivine")
        .toolbar {
            ToolbarSpacer(.flexible, placement: .primaryAction)
            ToolbarItemGroup(placement: .primaryAction) {
                let pending = session.enrollment != nil && session.enrollment?.stage != .ready
                Button(pending ? "Resume Add Agent" : "Add Agent", systemImage: "plus") {
                    navigation.sheet = .addAgent
                }
                .help(pending ? "Resume Add Agent" : "Add Agent")
                .disabled(navigation.sheet != nil || !session.isOpen || session.isBusy)
            }
        }
    }

    private func accountName(_ account: AllMonitorActivity.Account, duplicate: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: account.title)
                .lineLimit(nil)
                .fixedSize(horizontal: false, vertical: true)
            if duplicate {
                Text(verbatim: account.id).font(.caption).foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
    }

    private var paneMenu: some View {
        Menu(navigation.pane.rawValue) {
            Picker("Account View", selection: $navigation.pane) { paneChoices }
                .pickerStyle(.inline)
        }
        .fixedSize(horizontal: true, vertical: false)
        .help("Switch Account View")
        .accessibilityLabel("Account View")
        .accessibilityValue(navigation.pane.rawValue)
    }

    private var paneChoices: some View {
        ForEach(MonitorPane.allCases, id: \.self) { pane in
            Text(pane.rawValue).tag(pane)
        }
    }

    @ViewBuilder
    private func detail(colors: MonitorSymbolPreferences) -> some View {
        if let monitor = session.monitor {
            MonitorAccountView(
                monitor: monitor, proof: session.recoveryProof, navigation: $navigation,
                symbolColor: colors.assignment(for: monitor.name),
                chooseSymbolColor: { choice in
                    guard session.monitor?.name == monitor.name else { return }
                    var updated = MonitorSymbolPreferences(
                        accountIDs: Set(session.allActivity?.accounts.map(\.id) ?? []).union([monitor.name]),
                        saved: savedSymbolColors
                    )
                    updated.choose(choice, for: monitor.name)
                    if let encoded = updated.encoded() { savedSymbolColors = encoded }
                },
                combined: session.allActivity,
                localRecoveryAvailable: !session.usesProtectedLaunch,
                isBusy: session.isBusy,
                send: { action, fields in
                    guard session.monitor?.name == monitor.name else { return }
                    session.send(action, fields)
                },
                lockRecovery: session.lockRecovery
            )
            .id(monitor.name)
        } else if let activity = session.allActivity {
            if activity.accounts.isEmpty {
                ContentUnavailableView {
                    Label("No Agents", systemImage: "person.crop.circle.badge.plus")
                } description: {
                    Text("Add an agent to follow its Bitcoin Cash activity.")
                } actions: {
                    if !session.hiddenMonitors.isEmpty {
                        Button("Hidden Monitors…") { navigation.sheet = .management(.hiddenMonitors) }
                    }
                    Button("Review Earlier Pairing…") { navigation.sheet = .management(.earlierMonitors) }
                    Button("Restore a Restricted Wallet…") { navigation.sheet = .management(.restoreWallet) }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                AllActivityPane(activity: activity, browsing: $navigation.browsing)
                    .modifier(ActivityToolbar(browsing: $navigation.browsing))
            }
        } else if let problem = session.monitorError ?? session.error {
            ContentUnavailableView {
                Label("Monitor Unavailable", systemImage: "network.slash")
            } description: {
                Text(problem)
            } actions: {
                Button(session.isOpen ? "Retry" : "Reconnect", action: session.retryMonitor)
                    .disabled(session.isBusy)
            }
        } else {
            ProgressView("Opening Olivine…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private func sheet(_ route: MonitorSheet) -> some View {
        switch route {
        case .addAgent:
            AddAgentSheet(session: session, copyStatus: activationCopy, finish: { navigation.sheet = nil })
        case .management(let route):
            switch route {
            case .earlierMonitors, .importMonitor:
                MonitorAdmissionsView(route: route, session: session, showAllActivity: { select(.allActivity) })
            case .hiddenMonitors:
                HiddenMonitorsView(session: session)
            case .stopAccess:
                StopAccessView(session: session)
            case .manageWallet, .restoreWallet, .pairWallet:
                if let access = session.ownerAccess {
                    OwnerWalletForm(route: route, session: session, access: access)
                } else {
                    ownerSessionRequired(route)
                }
            case .recoverFunds:
                if let access = session.ownerAccess {
                    OwnerRecoveryView(wallets: session.names, access: access, refreshWallets: session.retryMonitor)
                } else {
                    ownerSessionRequired(route)
                }
            case .reviewUpdate:
                ExecutableUpdateView(session: session)
            }
        }
    }

    private func ownerSessionRequired(_ route: MonitorManagementRoute) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(route.title).font(.title2)
            Text("This window cannot open a separate owner wallet session. Open a verified copy of Olivine in your trusted owner environment and choose this action under Management.")
            if route == .recoverFunds {
                Text("After runner loss, use your own backup to restore a restricted wallet there before choosing Recover Wallet Funds.")
            }
            HStack {
                Spacer()
                Button("Done") { navigation.sheet = nil }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(maxWidth: 460)
        .presentationSizing(.form)
    }

    private func select(_ destination: MonitorDestination) {
        guard !session.isBusy else { return }
        switch destination {
        case .allActivity:
            lastMonitor = ""
            if session.monitor != nil { session.send("monitor_close") }
        case .account(let id):
            if session.monitor?.name != id { session.send("monitor_open", ["name": id]) }
        }
    }
}

private struct ActivityToolbar: ViewModifier {
    @Binding var browsing: ActivityBrowsing
    @FocusState private var searchFocused: Bool

    func body(content: Content) -> some View {
        content
            .searchable(text: $browsing.query, isPresented: $browsing.isSearching, placement: .toolbar,
                        prompt: "Search Activity")
            .searchFocused($searchFocused)
            .onChange(of: browsing.isSearching) { _, showing in
                searchFocused = showing
                if !showing { browsing.query = "" }
            }
            .toolbar {
                ToolbarItem(placement: .primaryAction) { filter }
                DefaultToolbarItem(kind: .search, placement: .primaryAction)
            }
    }

    private var filter: some View {
        Menu {
            Picker("Filter Activity", selection: $browsing.filter) {
                ForEach(ActivityFilter.allCases, id: \.self) { option in
                    Text(option.rawValue).tag(option)
                }
            }
            .pickerStyle(.inline)
        } label: {
            Label(browsing.filter == .all ? "Filter Activity" : browsing.filter.rawValue,
                  systemImage: "line.3.horizontal.decrease.circle")
        }
        .help("Filter Activity")
        .accessibilityLabel("Filter Activity")
        .accessibilityValue(browsing.filter.rawValue)
    }
}

private struct AllActivityPane: View {
    let activity: AllMonitorActivity
    @Binding var browsing: ActivityBrowsing

    var body: some View {
        ActivityPane(rows: activity.transactions.map(ActivityRow.init),
                     emptyTitle: activity.networks.contains(where: \.complete) ? "No Verified Activity" : "Waiting for Chain Data",
                     browsing: $browsing) {
            ForEach(activity.networks) { network in
                let label = network.current ? "Combined balance" : "Last combined verified balance"
                let title = activity.networks.count == 1 ? label : "\(networkTitle(network.network)) · \(label)"
                ActivityBalance(title: title, amount: network.complete ? network.confirmed : nil)
            }
        } coverage: {
            ForEach(activity.networks) { network in
                if let height = network.height {
                    ActivityVerification(title: verification(for: network, height: height),
                                         symbol: network.current ? "checkmark.seal" : "clock",
                                         freshness: checkedAt(network.checkedAt))
                }
                if !network.complete {
                    Text(activity.networks.count == 1 ? "Awaiting common verified coverage"
                         : "\(networkTitle(network.network)) · Awaiting common verified coverage")
                        .foregroundStyle(.secondary)
                }
            }
            let inactive = activity.accounts.filter { $0.status != .connected }
            if let account = inactive.first, inactive.count == 1 {
                Label("\(account.title) · \(account.status.title)", systemImage: account.status.symbol)
                    .foregroundStyle(.secondary)
            } else if !inactive.isEmpty {
                Menu("\(inactive.count.formatted()) accounts need attention") {
                    ForEach(inactive) { account in
                        Label("\(account.title) · \(account.status.title)", systemImage: account.status.symbol)
                    }
                }
            }
        }
    }

    private func verification(for network: AllMonitorActivity.Network, height: UInt64) -> String {
        let prefix = activity.networks.count > 1 ? "\(networkTitle(network.network)) " : ""
        return "\(prefix)\(network.current ? "Verified" : "Last verified") through block \(height.formatted())"
    }
}

private struct MonitorAccountView: View {
    let monitor: MonitorOverview
    let proof: String?
    @Binding var navigation: MonitorWindowNavigation
    let symbolColor: MonitorSymbolAssignment
    let chooseSymbolColor: @MainActor @Sendable (MonitorSymbolColor?) -> Void
    let combined: AllMonitorActivity?
    let localRecoveryAvailable: Bool
    let isBusy: Bool
    let send: (String, [String: String]) -> Void
    let lockRecovery: () -> Void

    @State private var recoveryForm: RecoveryFormMode?
    @State private var choosingReceipt = false
    @State private var receipt = FileSelection()
    @State private var settingPeer = false
    @State private var editingPlatform = false
    @State private var confirmingRemoval = false
    @State private var confirmingRetirement = false
    @State private var platform = ""

    var body: some View {
        Group {
            switch navigation.pane {
            case .activity:
                activity.modifier(ActivityToolbar(browsing: $navigation.browsing))
            case .account:
                account
            case .recovery:
                recovery
            }
        }
        .sheet(item: $recoveryForm) { mode in
            MonitorRecoveryForm(mode: mode, monitor: monitor, send: send)
        }
        .sheet(isPresented: $settingPeer) {
            MonitorPeerForm(send: send)
        }
        .alert("Platform Label", isPresented: $editingPlatform) {
            TextField("Optional local label", text: $platform)
            Button("Cancel", role: .cancel) {}
            Button("Save") { send("monitor_platform", ["platform": platform]) }
        }
        .fileImporter(isPresented: $choosingReceipt, allowedContentTypes: [.data]) { result in
            if let path = receipt.receive(result) {
                receipt = FileSelection()
                send("monitor_receipt_import", ["receipt": path])
            }
        }
        .confirmationDialog("Remove Monitor?", isPresented: $confirmingRemoval, titleVisibility: .visible) {
            Button("Remove Monitor", role: .destructive) {
                send("monitor_remove", ["name": monitor.name, "confirm": "yes"])
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This hides \(monitor.title) from the sidebar and All Activity. Its saved history stays on this Mac. To show it again, choose Management → Hidden Monitors.")
        }
    }

    private var activity: some View {
        let sameNetwork = (combined?.transactions ?? []).filter { $0.network == monitor.network }
        let rows = monitor.transactions.map { transaction in
            ActivityRow(transaction, monitor: monitor, combined: sameNetwork.first { $0.id == transaction.id })
        }
        let title = monitor.height == nil ? monitor.activityStatusTitle : "No Verified Activity"
        return ActivityPane(rows: rows, emptyTitle: title,
                            browsing: $navigation.browsing) {
            ActivityBalance(title: monitor.balanceTitle, amount: monitor.confirmed)
            if monitor.status != .connected {
                Label("Current balance unavailable", systemImage: monitor.status.symbol)
                    .foregroundStyle(.secondary)
            }
        } coverage: {
            chainCoverage
        }
    }

    private var chainCoverage: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading) {
                if receipt.failed {
                    Label("Couldn’t choose the payment receipt.", systemImage: "exclamationmark.triangle")
                    Button("Choose Receipt Again…") { choosingReceipt = true }
                }
                if let height = monitor.height {
                    ActivityVerification(
                        title: monitor.status == .connected ? "Verified through block \(height.formatted())"
                            : "Last verified through block \(height.formatted())",
                        symbol: monitor.status == .connected ? "checkmark.seal" : "clock",
                        freshness: checkedAt(monitor.lastChecked)
                    )
                }
                if monitor.status != .connected || monitor.height == nil {
                    Label(monitor.activityStatusTitle, systemImage: monitor.status.symbol)
                        .foregroundStyle(.secondary)
                }
                let coverage = monitor.status == .connected
                    ? "Receive and change coverage complete" : "Last verified receive and change coverage complete"
                Text(monitor.historyComplete ? coverage : "Chain coverage is incomplete.")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Menu {
                if let start = monitor.coverageStart {
                    Text("Scan start block \(start.formatted())")
                }
                Text("Receive indices \(indices(endingBefore: monitor.receiveEnd))")
                Text("Change indices \(indices(endingBefore: monitor.changeEnd))")
                if let progress = monitor.chainProgress {
                    Text("Selected header \(progress.selectedTip.height.formatted())")
                    if let scanned = progress.scannedTip {
                        Text("Last scanned block \(scanned.height.formatted())")
                    }
                }
                if monitor.canSetPeer == true && monitor.status != .connected {
                    Button("Set BCH Peer…") { settingPeer = true }
                }
                if monitor.localWallet != true {
                    Button("Import Payment Receipt…") { choosingReceipt = true }
                }
            } label: {
                Label("Chain Coverage", systemImage: "ellipsis.circle").labelStyle(.iconOnly)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Chain Coverage")
        }
    }

    private var account: some View {
        Form {
            Section("Identity") {
                LabeledContent("Name", value: monitor.title)
                LabeledContent("Installation", value: monitor.runnerName)
                LabeledContent("Local platform label") {
                    Button(monitor.platform ?? "Add Label…") {
                        platform = monitor.platform ?? ""
                        editingPlatform = true
                    }
                }
                LabeledContent("Public identity") { selectable(monitor.identity) }
                LabeledContent("Symbol Color") {
                    MonitorSymbolMenu(assignment: symbolColor, choose: chooseSymbolColor)
                }
            }
            Section("Wallet") {
                LabeledContent("Network", value: networkTitle(monitor.network))
                LabeledContent("Derivation path") { selectable(monitor.path) }
                if let retirement = monitor.retirement {
                    LabeledContent("Funding", value: retirement == .retired ? "Retired" : "Unavailable")
                }
                if !monitor.receiveAddress.isEmpty {
                    DisclosureGroup("Recorded Addresses") {
                        LabeledContent("Original receive address") { selectable(monitor.receiveAddress) }
                        if let receive = monitor.receivePreview, receive != monitor.receiveAddress {
                            LabeledContent("Receive index 0") { selectable(receive) }
                        }
                        if let change = monitor.changePreview {
                            LabeledContent("Change index 0") { selectable(change) }
                        }
                        Text("For first funding, ask the installation to verify the current funding address.")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                LabeledContent("Access on this Mac", value: "Watch-only")
                if let access = monitor.localAccess {
                    LabeledContent("Local client access", value: access.title)
                }
                if let report = monitor.permissions {
                    LabeledContent(
                        monitor.localAccess?.revocationConfirmed == true ? "Grant" : "Last reported spending access",
                        value: report.clientGrant?.capitalized ?? "Unknown"
                    )
                    LabeledContent("Chat review", value: report.chatReviewLabel)
                    DisclosureGroup("Reported Wallet Policy") {
                        LabeledContent("Reported wallet policy", value: report.spending)
                        if let capabilities = report.capabilityNames, !capabilities.isEmpty {
                            LabeledContent("Reported capabilities", value: capabilities.joined(separator: ", "))
                        }
                    }
                } else {
                    LabeledContent("Spending access", value: "Unknown")
                    LabeledContent("Chat review", value: "Unreported")
                }
            } header: {
                Text("Permissions")
            } footer: {
                VStack(alignment: .leading) {
                    if let report = monitor.permissions {
                        Label(
                            "Authenticated report from \(report.source) · \(date(report.observedAt), format: .relative(presentation: .named))",
                            systemImage: "checkmark.seal"
                        )
                        if report.stale {
                            Label(
                                monitor.localAccess?.revocationConfirmed == true
                                    ? "The last authenticated report is stale."
                                    : "The last authenticated report is stale. Current access is unknown.",
                                systemImage: "clock"
                            )
                        }
                    } else {
                        Text("No authenticated report is available.")
                    }
                    if monitor.localWallet != true {
                        PasteButton(payloadType: String.self) { records in
                            guard records.count == 1, let report = records.first else { return }
                            send("monitor_report_paste", ["record": report])
                        }
                        .accessibilityLabel("Paste Signed Report")
                    }
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            if monitor.localWallet == true {
                pendingPayments
            }
            Section {
                Button("Remove Monitor…", role: .destructive) { confirmingRemoval = true }
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder
    private var recovery: some View {
        if monitor.localWallet == true {
            localRecovery
        } else if monitor.recoveryConfigured && proof == nil {
            ContentUnavailableView {
                Label("Recovery Is Locked", systemImage: "lock.fill")
            } description: {
                Text("Use your vault passphrase to verify the backup or restore \(monitor.title)’s wallet on this Mac.")
            } actions: {
                Button("Unlock Recovery…") { recoveryForm = .verify }
                    .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            Form {
                if let proof {
                    Section("Backup Verification") {
                        LabeledContent("Encrypted backup", value: "Saved on this Mac")
                        LabeledContent("Original receive address") {
                            Label("Matches the backup", systemImage: "checkmark.circle.fill")
                        }
                        Button("Verify Again…") { recoveryForm = .verify }
                        DisclosureGroup("Recovery Proof") {
                            selectable(proof).privacySensitive()
                        }
                        Button("Lock Recovery", systemImage: "lock", action: lockRecovery)
                    }
                }
                Section(monitor.recoveryConfigured ? "Restore Wallet" : "Owner Backup") {
                    if monitor.recoveryConfigured {
                        Button("Restore Restricted Wallet…") { recoveryForm = .restore }
                        if monitor.deliveredBackupAvailable == true {
                            Button("Export Owner Backup…") { recoveryForm = .export }
                        }
                        Text("Keys already delivered to the installation can still spend from this account.")
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Verify the owner’s backup before funding this account.")
                        if monitor.deliveredBackupAvailable == true {
                            Button("Use Delivered Backup…") { recoveryForm = .delivered }
                        }
                        if monitor.recoveryHandoffAvailable == true {
                            Button("Use Saved Encrypted Backup…") { recoveryForm = .importBackup }
                        }
                        Button("Use Recovery Words…") { recoveryForm = .save }
                    }
                }
            }
            .formStyle(.grouped)
        }
    }

    private var localRecovery: some View {
        Form {
            pendingPayments
            Section("Owner Backup") {
                Label("Recovery Is Locked", systemImage: "lock.fill")
                if localRecoveryAvailable {
                    Button("Verify Backup…") { recoveryForm = .verify }
                    Button("Restore Restricted Wallet…") { recoveryForm = .restore }
                }
            }
            Section("Retirement") {
                switch monitor.retirement {
                case .retired:
                    Label("Account Retired", systemImage: "checkmark.circle")
                    Text("Keep monitoring this account for payments that confirm and deposits to old addresses.")
                case .unavailable:
                    Label("Retirement Status Unavailable", systemImage: "exclamationmark.triangle")
                    Text("Olivine will withhold receive addresses until it can verify this account’s retirement status.")
                case nil:
                    Text("Retire the account to stop Olivine from providing its receive addresses. Keep its monitor to follow past activity and late deposits.")
                    if localRecoveryAvailable {
                        Button("Retire Account…", role: .destructive) { confirmingRetirement = true }
                    }
                }
                Text("To revoke the local client’s grant, use Stop Access in Management. If the original installation is lost, the last report can’t confirm access has stopped. Copied account keys can still spend.")
                    .foregroundStyle(.secondary)
            }
            if monitor.network == "mainnet" {
                Section("Remaining Funds") {
                    Text("Restore a restricted wallet, then use Management → Recover Wallet Funds. Check pending payments and verified coverage before approving a recovery payment. A later deposit needs a new review and approval.")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .disabled(isBusy)
        .confirmationDialog("Retire This Account?", isPresented: $confirmingRetirement, titleVisibility: .visible) {
            Button("Retire Account", role: .destructive) {
                send("monitor_retire", ["monitor": monitor.name, "confirm": "yes"])
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Olivine will stop providing this account’s receive addresses. Retirement keeps your monitor and history. Moving funds requires separate approval.")
        }
    }

    private var pendingPayments: some View {
        let evidence = monitor.paymentEvidence ?? .unavailable
        return Section("Pending Payments") {
            Label(evidence.title, systemImage: evidence.retainedAdmission ? "clock" : "questionmark.circle")
            if evidence.retainedAdmission {
                Text("Olivine recorded a payment that this monitor hasn’t seen confirmed. It could still go through after you stop access or retire this account.")
                    .foregroundStyle(.secondary)
            } else {
                Text("The monitor can’t determine whether any payments are still pending.")
                    .foregroundStyle(.secondary)
            }
            Text(evidence.chainCoverage.title)
                .foregroundStyle(.secondary)
        }
    }

    private func indices(endingBefore end: UInt32) -> String {
        guard end > 0 else { return "None" }
        return "0 to \((end - 1).formatted())"
    }
}

private func checkedAt(_ seconds: UInt64?) -> String? {
    seconds.map { "Checked \(date($0).formatted(.relative(presentation: .named)))" }
}

struct MonitorSectionTitle: View {
    let title: String

    init(_ title: String) { self.title = title }

    var body: some View {
        Text(title).font(.title2.weight(.semibold)).foregroundStyle(.primary)
            .accessibilityHeading(.h2)
    }
}

private struct MonitorPeerForm: View {
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var peer = ""

    var body: some View {
        Form {
            Section("Set BCH Peer") {
                TextField("BCH peer IP:port", text: $peer)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                Button("Connect") {
                    send("monitor_connect", ["peer": peer])
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(peer.isEmpty)
            }
        }
        .formStyle(.grouped)
        .presentationSizing(.form)
    }
}

private enum RecoveryFormMode: String, Identifiable {
    case save, verify, restore, delivered, export
    case importBackup = "import"

    var id: Self { self }
    var title: String {
        switch self {
        case .save: "Save and Verify Backup"
        case .verify: "Unlock and Verify Backup"
        case .restore: "Restore Restricted Wallet"
        case .importBackup: "Import and Verify Backup"
        case .delivered: "Verify Delivered Backup"
        case .export: "Export Owner Backup"
        }
    }

    var createsVault: Bool {
        self == .save || self == .importBackup || self == .delivered
    }
}

private struct MonitorRecoveryForm: View {
    private enum LocalSource: String {
        case saved, words
    }

    let mode: RecoveryFormMode
    let monitor: MonitorOverview
    let send: (String, [String: String]) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var source = LocalSource.saved
    @State private var vault = ""
    @State private var confirmation = ""
    @State private var vaultFormat = "single-line"
    @State private var words = ""
    @State private var seed = ""
    @State private var seedFormat = "single-line"
    @State private var pairing = FileSelection()
    @State private var invitation = ""
    @State private var signedRequest = ""
    @State private var walletName = ""
    @State private var newVault = ""
    @State private var newVaultConfirmation = ""
    @State private var newVaultFormat = "single-line"
    @State private var backupFile = FileSelection()
    @State private var recoveryCode = ""
    @State private var recoveryCodeFormat = "single-line"
    @State private var backupDirectory = FileSelection()
    @State private var recoveryCodeDirectory = FileSelection()

    var body: some View {
        Form {
            if mode == .importBackup {
                Section("Saved Encrypted Backup") {
                    MonitorPathField("Saved backup file", path: $backupFile)
                    Text("Choose backup.oliv from your saved backup folder.")
                        .foregroundStyle(.secondary)
                    SecureField("Recovery code", text: $recoveryCode).privacySensitive()
                    DisclosureGroup("Recovery Code Format") {
                        Picker("Format", selection: $recoveryCodeFormat) {
                            Text("Single line").tag("single-line")
                            Text("Raw bytes hex").tag("raw-hex")
                        }
                    }
                }
            }
            if mode == .export {
                Section("Independent Storage") {
                    MonitorPathField("Backup folder", path: $backupDirectory, kind: .folder)
                    MonitorPathField("Separate recovery code folder", path: $recoveryCodeDirectory, kind: .folder)
                }
            }
            Section(mode.createsVault ? "Local Recovery Vault" : title) {
                LabeledContent("Network", value: monitor.network.capitalized)
                LabeledContent("BIP32 account path", value: monitor.path)
                if isLocal {
                    LabeledContent("Account", value: monitor.title)
                    Picker("Backup", selection: $source) {
                        Text("Saved Owner Vault").tag(LocalSource.saved)
                        Text("Original Recovery Words").tag(LocalSource.words)
                    }
                    .onChange(of: source) { clearBackupInput() }
                }
                if isLocal && source == .words {
                    mnemonicFields
                } else {
                    SecureField(vaultLabel, text: $vault).privacySensitive()
                    if mode.createsVault {
                        SecureField("Confirm recovery vault passphrase", text: $confirmation)
                            .privacySensitive()
                        vaultCheck.feedback("Recovery vault passphrases don’t match.")
                    }
                    VaultFormatControl(format: $vaultFormat)
                }
            }
            if mode == .restore {
                Section("New Wallet") {
                    TextField("Wallet name", text: $walletName)
                    SecureField("New wallet vault passphrase", text: $newVault).privacySensitive()
                    SecureField("Confirm new wallet vault passphrase", text: $newVaultConfirmation).privacySensitive()
                    newVaultCheck.feedback("New wallet passphrases don’t match.")
                    VaultFormatControl(format: $newVaultFormat)
                    Text("The restored wallet starts locked and restricted, with no installation grants.")
                        .foregroundStyle(.secondary)
                }
            } else if mode == .save {
                Section("Backup") {
                    mnemonicFields
                }
                if monitor.recoveryHandoffAvailable != true {
                    Section("Private Handoff") {
                        MonitorPathField("Owner pairing directory", path: $pairing, kind: .folder)
                        TextField("Recovery invitation hex", text: $invitation)
                        TextField("Signed recovery request hex", text: $signedRequest)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .safeAreaInset(edge: .bottom) {
            VStack {
                Divider()
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { dismiss() }
                    Button(title, action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canSubmit)
                }
                .padding([.horizontal, .bottom])
            }
            .background(.background)
        }
        .presentationSizing(.form)
        .onDisappear(perform: clearInputs)
    }

    private var isLocal: Bool { monitor.localWallet == true }
    private var title: String { isLocal && mode == .verify ? "Verify Backup" : mode.title }

    private var vaultLabel: String {
        if isLocal { return "Owner vault passphrase" }
        return mode.createsVault ? "New recovery vault passphrase" : "Recovery vault passphrase"
    }

    @ViewBuilder
    private var mnemonicFields: some View {
        SecureField("English recovery words", text: $words).privacySensitive()
        SecureField("BIP39 seed passphrase (optional)", text: $seed).privacySensitive()
        Picker("Seed passphrase format", selection: $seedFormat) {
            Text("Single line").tag("single-line")
            Text("Exact UTF-8 hex").tag("utf8-hex")
        }
    }

    private var vaultCheck: PassphraseConfirmation {
        .recoveryVault(vault, confirmation, format: vaultFormat)
    }

    private var newVaultCheck: PassphraseConfirmation {
        .recoveryVault(newVault, newVaultConfirmation, format: newVaultFormat)
    }

    private var canSubmit: Bool {
        let hasBackupInput = isLocal && source == .words ? !words.isEmpty : !vault.isEmpty
        guard hasBackupInput, !mode.createsVault || vaultCheck == .ready else { return false }
        switch mode {
        case .verify:
            return true
        case .restore:
            return !walletName.isEmpty && newVaultCheck == .ready
        case .importBackup:
            return backupFile.isReady && !recoveryCode.isEmpty
        case .delivered:
            return true
        case .export:
            return backupDirectory.isReady && recoveryCodeDirectory.isReady
        case .save:
            guard !words.isEmpty else { return false }
            return monitor.recoveryHandoffAvailable == true
                || (pairing.isReady && !invitation.isEmpty && !signedRequest.isEmpty)
        }
    }

    private func submit() {
        guard canSubmit else { return }
        var fields = ["vault": vault, "vault-format": vaultFormat]
        if isLocal {
            fields = ["monitor": monitor.name, "source": source.rawValue]
            switch source {
            case .saved:
                fields["vault"] = vault
                fields["vault-format"] = vaultFormat
            case .words:
                fields["words"] = words
                fields["seed-passphrase"] = seed
                fields["seed-format"] = seedFormat
            }
        }
        switch mode {
        case .importBackup:
            fields["backup-file"] = backupFile.path
            fields["recovery-code"] = recoveryCode
            fields["recovery-code-format"] = recoveryCodeFormat
            fields["vault-confirm"] = confirmation
        case .delivered:
            fields["vault-confirm"] = confirmation
        case .export:
            fields["backup-directory"] = backupDirectory.path
            fields["recovery-code-directory"] = recoveryCodeDirectory.path
        case .save:
            fields["vault-confirm"] = confirmation
            fields["words"] = words
            fields["seed-passphrase"] = seed
            fields["seed-format"] = seedFormat
            if monitor.recoveryHandoffAvailable != true {
                fields["pairing"] = pairing.path
                fields["invitation"] = invitation
                fields["signed-request"] = signedRequest
            }
        case .restore:
            fields["name"] = walletName
            fields["new-vault"] = newVault
            fields["new-vault-confirm"] = newVaultConfirmation
            fields["new-vault-format"] = newVaultFormat
        case .verify:
            break
        }
        let prefix = isLocal ? "monitor_local_recovery" : "monitor_recovery"
        clearInputs()
        send("\(prefix)_\(mode.rawValue)", fields)
        dismiss()
    }

    private func clearBackupInput() {
        vault = ""
        words = ""
        seed = ""
    }

    private func clearInputs() {
        clearBackupInput()
        confirmation = ""
        newVault = ""
        newVaultConfirmation = ""
        recoveryCode = ""
    }
}

struct FileSelection {
    var path = "" {
        didSet {
            if !path.utf8.elementsEqual(oldValue.utf8) { failed = false }
        }
    }
    private(set) var failed = false
    var isReady: Bool { !failed && !path.isEmpty }

    // Only a new success can trigger an immediate import. A failed replacement
    // leaves the previous entry visible but unusable until edited or reselected.
    @discardableResult
    mutating func receive(_ result: Result<URL, any Error>) -> String? {
        switch result {
        case .success(let url):
            failed = false
            path = url.path
            return path
        case .failure(let error):
            if !(error is CancellationError) && (error as? CocoaError)?.code != .userCancelled {
                failed = true
            }
            return nil
        }
    }
}

struct MonitorPathField: View {
    let title: String
    @Binding var selection: FileSelection
    let kind: UTType

    @State private var choosing = false

    init(_ title: String, path: Binding<FileSelection>, kind: UTType = .data) {
        self.title = title
        self._selection = path
        self.kind = kind
    }

    var body: some View {
        HStack {
            TextField(title, text: $selection.path)
            Button("Choose…") { choosing = true }
                .accessibilityLabel("Choose \(title)")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [kind]) { result in
            selection.receive(result)
        }
        if selection.failed {
            Label(selection.path.isEmpty
                  ? "Couldn’t choose this location. Try again or enter a path."
                  : "Selection failed. The previous path is unchanged. Choose again or edit the path.",
                  systemImage: "exclamationmark.triangle")
                .foregroundStyle(.secondary)
        }
    }
}

func date(_ seconds: UInt64) -> Date {
    Date(timeIntervalSince1970: TimeInterval(seconds))
}

func satoshis(_ amount: UInt64) -> String {
    "\(amount.formatted()) sat"
}

func selectable(_ text: String) -> some View {
    Text(text)
        .font(.system(.caption, design: .monospaced))
        .textSelection(.enabled)
}
