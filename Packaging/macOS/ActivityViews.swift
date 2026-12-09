import SwiftUI

enum ActivityFilter: String, CaseIterable {
    case all = "All", received = "Received", sent = "Sent", transfers = "Transfers"

    var title: String { self == .transfers ? "Internal Transfer" : rawValue }

    var tint: Color {
        switch self {
        case .received: .blue
        case .sent: .red
        case .transfers: .indigo
        case .all: .secondary
        }
    }

    var icon: String {
        switch self {
        case .all: "list.bullet"
        case .received: "arrow.down.left"
        case .sent: "arrow.up.right"
        case .transfers: "arrow.left.arrow.right"
        }
    }
}

struct ActivityRow: Identifiable {
    struct Detail: Identifiable {
        let id: String
        let name: String
        let value: String

        init(name: String, value: String, id: String? = nil) {
            self.id = id ?? name
            self.name = name
            self.value = value
        }
    }

    let txid: String
    let network: String
    let title: String
    let kind: ActivityFilter
    let time: Date?
    let height: UInt64?
    let confirmations: UInt64?
    let amount: String
    let fee: UInt64?
    let transferred: UInt64?
    let details: [Detail]
    let conflictingBlocks: Bool

    var id: String { "\(network)/\(txid)" }

    init(_ transaction: AllMonitorActivity.Transaction) {
        txid = transaction.id
        network = transaction.network
        title = transaction.participants
        kind = transaction.transfer != nil ? .transfers
            : (transaction.accounts.contains { $0.outgoing > 0 } ? .sent : .received)
        time = transaction.blockTime.map(date)
        height = transaction.height
        confirmations = transaction.confirmations
        amount = transaction.delta.map(signedSatoshis) ?? "Unavailable"
        fee = transaction.fee
        transferred = transaction.transfer
        details = transaction.presentedDetails
        conflictingBlocks = transaction.conflictingBlocks
    }

    init(_ transaction: WalletTransaction, monitor: MonitorOverview, combined: AllMonitorActivity.Transaction?) {
        txid = transaction.id
        network = monitor.network
        let matching = combined.flatMap { row -> AllMonitorActivity.Transaction? in
            guard row.network == monitor.network, row.id == transaction.id,
                  !row.conflictingBlocks, row.height == transaction.height,
                  row.accounts.contains(where: {
                      $0.id == monitor.name && $0.incoming == transaction.incoming && $0.outgoing == transaction.outgoing
                  }) else { return nil }
            return row
        }
        title = matching?.transfer != nil ? matching?.participants ?? monitor.title : monitor.title
        kind = matching?.transfer != nil ? .transfers : (transaction.outgoing > 0 ? .sent : .received)
        time = transaction.blockTime.map(date)
        height = transaction.height
        confirmations = monitor.confirmations(for: transaction)
        amount = transaction.delta.map(signedSatoshis) ?? transaction.balanceChange()
        fee = transaction.fee ?? matching?.fee
        transferred = matching?.transfer
        let selectedDetails = [
            Detail(name: "Account inputs", value: satoshis(transaction.outgoing)),
            Detail(name: "Account outputs", value: satoshis(transaction.incoming)),
            transaction.paid.map { Detail(name: "Reported account payment", value: satoshis($0)) },
            transaction.outgoing > 0 && matching?.transfer == nil
                ? Detail(name: "Authenticated receipt", value: transaction.attributedInstallation ?? "Unavailable")
                : nil,
        ].compactMap { $0 }
        details = (matching?.transfer != nil ? matching?.presentedDetails ?? [] : []) + selectedDetails
        conflictingBlocks = combined?.conflictingBlocks ?? false
    }

    func matches(_ query: String) -> Bool {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return term.isEmpty || ([title, network, txid, amount, kind.title, kind.rawValue]
                         + details.flatMap { [$0.name, $0.value] })
            .contains { $0.localizedStandardContains(term) }
    }
}

private extension AllMonitorActivity.Transaction {
    func displayName(_ account: Observation) -> String {
        accounts.lazy.filter { $0.title == account.title }.dropFirst().isEmpty
            ? account.title : "\(account.title) · \(account.id)"
    }

    var participants: String {
        if transfer != nil {
            let sources = accounts.filter { $0.outgoing > 0 }.map(displayName)
            let destinations = accounts.filter { $0.outgoing == 0 && $0.incoming > 0 }.map(displayName)
            if !sources.isEmpty, !destinations.isEmpty {
                return "\(sources.joined(separator: ", ")) → \(destinations.joined(separator: ", "))"
            }
        }
        return accounts.map(displayName).joined(separator: ", ")
    }

    var presentedDetails: [ActivityRow.Detail] {
        accounts.flatMap { account in
            let name = displayName(account)
            return [
                ActivityRow.Detail(name: name, value: account.delta.map(signedSatoshis) ?? "Unavailable", id: "delta/\(account.id)"),
                account.outgoing > 0
                    ? ActivityRow.Detail(name: "Authenticated receipt for \(name)",
                                         value: account.confirmedBy ?? "Unavailable", id: "receipt/\(account.id)")
                    : nil,
                account.paid.map { ActivityRow.Detail(name: "Reported payment for \(name)", value: satoshis($0),
                                                       id: "payment/\(account.id)") },
            ].compactMap { $0 }
        } + [ActivityRow.Detail(name: "Combined change", value: delta.map(signedSatoshis) ?? "Unavailable")]
    }
}

struct ActivityBrowsing {
    var query = "" { didSet { if query != oldValue { transactionDetails = nil } } }
    var filter = ActivityFilter.all { didSet { if filter != oldValue { transactionDetails = nil } } }
    var isSearching = false
    private(set) var transactionDetails: ActivityRow.ID?

    mutating func setTransactionDetails(for id: ActivityRow.ID, presented: Bool) {
        if presented { transactionDetails = id }
        else if transactionDetails == id { transactionDetails = nil }
    }

    mutating func dismissTransactionDetails() {
        transactionDetails = nil
    }

    mutating func endSearch() {
        isSearching = false
        query = ""
    }
}

struct ActivityPane<Balance: View, Coverage: View>: View {
    let rows: [ActivityRow]
    let emptyTitle: String
    var emptyMessage: String? = nil
    @Binding var browsing: ActivityBrowsing
    @ViewBuilder let balance: Balance
    @ViewBuilder let coverage: Coverage

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading) {
                balance.padding([.top, .horizontal])
                ActivityTimeline(rows: rows, emptyTitle: emptyTitle, emptyMessage: emptyMessage, browsing: $browsing)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            VStack(alignment: .leading, spacing: 0) {
                Divider()
                VStack(alignment: .leading) { coverage }
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .background(.quinary)
        }
    }
}

struct ActivityBalance: View {
    let title: String
    let amount: UInt64?

    var body: some View {
        LabeledContent(title) {
            Text(amount.map(satoshis) ?? "Unavailable")
                .font(.title2)
                .monospacedDigit()
        }
    }
}

struct ActivityVerification: View {
    let title: String
    let symbol: String
    let freshness: String?

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline) {
                Label(title, systemImage: symbol)
                if let freshness { Text(freshness).foregroundStyle(.secondary) }
            }
            .fixedSize(horizontal: true, vertical: false)
            VStack(alignment: .leading) {
                Label(title, systemImage: symbol)
                if let freshness { Text(freshness).foregroundStyle(.secondary) }
            }
        }
    }
}

struct ActivityDates {
    private let calendar: Calendar
    private let format: Date.FormatStyle

    init(calendar: Calendar, locale: Locale, timeZone: TimeZone) {
        var localCalendar = calendar
        localCalendar.timeZone = timeZone
        self.calendar = localCalendar
        format = Date.FormatStyle(locale: locale, calendar: localCalendar, timeZone: timeZone)
    }

    func day(containing date: Date) -> Date {
        calendar.startOfDay(for: date)
    }

    func heading(for date: Date, now: Date = .now) -> String {
        let heading = format.weekday(.wide).month(.wide).day()
        return date.formatted(calendar.isDate(date, equalTo: now, toGranularity: .year) ? heading : heading.year())
    }

    func clockTime(for date: Date) -> String {
        date.formatted(format.hour().minute())
    }

    func detailsTime(for date: Date) -> String {
        "\(heading(for: date)) · \(clockTime(for: date))"
    }
}

private struct ActivityTimeline: View {
    let rows: [ActivityRow]
    let emptyTitle: String
    let emptyMessage: String?
    @Binding var browsing: ActivityBrowsing
    @Environment(\.calendar) private var calendar
    @Environment(\.locale) private var locale
    @Environment(\.timeZone) private var timeZone

    // Reserve a viewport for two rows with separate date headings.
    @ScaledMetric(relativeTo: .body) private var minimumListHeight: CGFloat = 240

    private struct Day: Hashable {
        let network: String
        let date: Date?
    }

    var body: some View {
        let dates = ActivityDates(calendar: calendar, locale: locale, timeZone: timeZone)
        let shown = rows.filter { (browsing.filter == .all || $0.kind == browsing.filter) && $0.matches(browsing.query) }
        let grouped = Dictionary(grouping: shown) { Day(network: $0.network, date: $0.time.map(dates.day(containing:))) }
        let multipleNetworks = Set(rows.map(\.network)).count > 1
        Group {
            if shown.isEmpty {
                if rows.isEmpty {
                    ContentUnavailableView(emptyTitle, systemImage: "list.bullet", description: emptyMessage.map { Text($0) })
                } else {
                    ContentUnavailableView("No Matching Activity", systemImage: "magnifyingglass",
                                           description: Text("Try a different search or filter."))
                }
            } else {
                List {
                    ForEach(grouped.keys.sorted(by: precedes), id: \.self) { group in
                        Section {
                            ForEach(grouped[group] ?? []) { row in
                                TransactionRow(row: row, dates: dates, showsDetails: detailsPresentation(for: row.id))
                            }
                        } header: {
                            let title = group.date.map { dates.heading(for: $0) } ?? "Block Time Unavailable"
                            Text(multipleNetworks ? "\(networkTitle(group.network)) · \(title)" : title)
                                .font(.headline)
                        }
                    }
                }
                .listStyle(.inset)
                .frame(minHeight: minimumListHeight)
                .accessibilityLabel("Transaction Activity")
            }
        }
        .onChange(of: shown.map(\.id)) { _, visibleIDs in
            if let open = browsing.transactionDetails, !visibleIDs.contains(open) {
                browsing.dismissTransactionDetails()
            }
        }
    }

    private func precedes(_ left: Day, _ right: Day) -> Bool {
        if left.network != right.network { return left.network > right.network }
        return (left.date ?? .distantPast) > (right.date ?? .distantPast)
    }

    private func detailsPresentation(for id: ActivityRow.ID) -> Binding<Bool> {
        Binding {
            browsing.transactionDetails == id
        } set: { presented in
            browsing.setTransactionDetails(for: id, presented: presented)
        }
    }
}

struct TransactionRow: View {
    let row: ActivityRow
    let dates: ActivityDates
    @Binding var showsDetails: Bool

    private var subtitle: String {
        [row.title.isEmpty ? nil : row.title, row.time.map(dates.clockTime(for:))]
            .compactMap { $0 }.joined(separator: " · ")
    }

    var body: some View {
        HStack {
            Button {
                showsDetails = true
            } label: {
                LabeledContent {
                    HStack {
                        Text(row.amount).monospacedDigit()
                        Image(systemName: "info.circle")
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)
                            .popover(isPresented: $showsDetails, attachmentAnchor: .rect(.bounds)) {
                                TransactionDetails(row: row, dates: dates)
                            }
                    }
                } label: {
                    Label {
                        VStack(alignment: .leading) {
                            Text(row.kind.title).font(.headline)
                            if !subtitle.isEmpty {
                                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                    } icon: {
                        Image(systemName: row.kind.icon).foregroundStyle(row.kind.tint)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel([row.kind.title, subtitle, row.amount].filter { !$0.isEmpty }.joined(separator: ", "))
            .accessibilityHint("Show transaction details")
        }
        .accessibilityElement(children: .contain)
    }
}

struct TransactionDetails: View {
    let row: ActivityRow
    let dates: ActivityDates

    var body: some View {
        ViewThatFits(in: .vertical) {
            details
            ScrollView { details }
        }
        // Fit the smallest detail column and keep space for scrolling below its toolbar.
        .frame(maxWidth: MonitorWindow.minimumDetailWidth, maxHeight: 400)
    }

    private var details: some View {
        VStack(alignment: .leading) {
            LabeledContent {
                Text(row.amount).monospacedDigit()
            } label: {
                Label { Text(row.kind.title).font(.headline) } icon: {
                    Image(systemName: row.kind.icon).foregroundStyle(row.kind.tint)
                }
            }
            Text(row.time.map(dates.detailsTime(for:)) ?? "Block time unavailable")
                .font(.caption)
                .foregroundStyle(.secondary)
            Divider()
            ForEach(row.details) { detail in
                LabeledContent(detail.name) {
                    Text(verbatim: detail.value)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if let transferred = row.transferred {
                LabeledContent("Transferred between monitored accounts", value: satoshis(transferred))
            }
            LabeledContent("Network fee", value: row.fee.map(satoshis) ?? "Unavailable")
            if row.conflictingBlocks {
                Label("Accounts report different verified blocks", systemImage: "exclamationmark.triangle")
            } else if let height = row.height {
                LabeledContent(row.confirmations == nil ? "Observed in block" : "Confirmed in block",
                               value: height.formatted())
            }
            if let confirmations = row.confirmations, !row.conflictingBlocks {
                LabeledContent("Confirmations", value: confirmations.formatted())
            }
            LabeledContent("Network", value: networkTitle(row.network))
            LabeledContent("Transaction ID") {
                Text(verbatim: row.txid)
                    .font(.callout.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help(row.txid)
            }
        }
        .padding()
    }
}

func networkTitle(_ network: String) -> String {
    "BCH \(network.capitalized)"
}

private func signedSatoshis(_ delta: Int64) -> String {
    let sign = delta < 0 ? "−" : (delta > 0 ? "+" : "")
    return "\(sign)\(satoshis(delta.magnitude))"
}
