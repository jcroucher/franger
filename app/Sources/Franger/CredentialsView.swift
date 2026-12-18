import FrangerCore
import SwiftUI

/// Credential inventory (PLAN §5.2): what's stored in the home folder and how well it's protected.
struct CredentialsView: View {
    @Environment(AppModel.self) private var model

    /// SSH keys have their own section below, with agent and settings detail.
    var items: [CredentialItem] { (model.result?.credentials ?? []).filter { $0.kind != .sshKey } }
    var exposed: [CredentialItem] {
        items.filter(\.state.isExposed).sorted { ($0.severity, $1.displayPath) > ($1.severity, $0.displayPath) }
    }
    var protected: [CredentialItem] { items.filter { [.helper, .passphrase, .hardware].contains($0.state) } }
    var other: [CredentialItem] { items.filter { $0.state == .unknown || $0.state == .clean } }

    var body: some View {
        ScrollViewReader { proxy in
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Credentials", subtitle: "Tokens, keys and logins stored in your home folder, and how well each one is protected.") {
                    VStack(alignment: .trailing, spacing: 4) {
                        CheckAgainButton()
                        if let date = model.credentialsChecked ?? model.result?.finishedAt {
                            Text("Last scan \(date.formatted(date: .abbreviated, time: .standard))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                if model.result != nil { ScanProgressStrip() }
                if model.result == nil {
                    ScanningPanel()
                } else if items.isEmpty && model.result?.ssh == nil {
                    EmptyState(title: "No credential files found", symbol: "checkmark.shield",
                               description: "None of the well-known credential locations exist in your home folder.")
                } else {
                    // The totals include SSH key files, which are listed in their own section.
                    let all = model.result?.credentials ?? []
                    let exposedAll = all.filter(\.state.isExposed).count
                    HStack(spacing: 12) {
                        stat("\(exposedAll)", "in plain text", exposedAll == 0 ? Section.monitor.tint : Section.secrets.tint)
                        stat("\(all.filter { [.helper, .passphrase, .hardware].contains($0.state) }.count)", "protected", Section.monitor.tint)
                        stat("\(all.filter { $0.state == .unknown }.count)", "couldn't check", .secondary)
                    }
                    if !exposed.isEmpty {
                        Card(title: "Stored in plain text", symbol: "exclamationmark.triangle") { rows(exposed, tappable: true) }
                    }
                    let coach = ShortLivedCoach.advice(for: all)
                    if !coach.isEmpty { ShortLivedCard(advice: coach) }
                    if !protected.isEmpty {
                        Card(title: "Protected", symbol: "checkmark.shield") { rows(protected, tappable: false) }
                    }
                    if !other.isEmpty {
                        Card(title: "Nothing found or couldn't check", symbol: "questionmark.folder") { rows(other, tappable: true) }
                    }
                    if let ssh = model.result?.ssh { SSHSection(report: ssh).id("ssh") }
                }
                DecoyCard()
                Label("Franger reads these files to count what's in them and never stores or shows a value. It checks well-known locations only, doesn't test whether a credential still works, and can't see copies made before. A protected file can still be read by any program running as you: moving secrets to the Keychain, a helper or a hardware key is what stops a stealer.",
                      systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 32).padding(.vertical, 28)
        }
        .onReceive(NotificationCenter.default.publisher(for: .init("FrangerScrollToSSH"))) { _ in
            withAnimation { proxy.scrollTo("ssh", anchor: .top) }
        }
        }
        .sheet(item: Binding(get: { model.selectedFinding }, set: { model.selectedFinding = $0 })) { f in
            FindingDetail(finding: f).frame(width: 560).padding(4)
        }
    }

    func stat(_ value: String, _ caption: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(size: 26, weight: .bold, design: .rounded)).foregroundStyle(color).monospacedDigit()
            Text(caption).font(.caption).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(minWidth: 130, alignment: .leading)
        .glass()
    }

    func finding(for item: CredentialItem) -> Finding? {
        model.findings.first { $0.category == .credentials && $0.path == item.path }
    }

    @ViewBuilder func rows(_ list: [CredentialItem], tappable: Bool) -> some View {
        VStack(spacing: 0) {
            ForEach(Array(list.enumerated()), id: \.element.id) { index, item in
                if index > 0 { Divider().opacity(0.5) }
                let f = tappable ? finding(for: item) : nil
                Button { if let f { model.selectedFinding = f } } label: { CredentialRow(item: item, showsChevron: f != nil) }
                    .buttonStyle(.plain)
                    .disabled(f == nil)
            }
        }
    }
}

struct CredentialRow: View {
    let item: CredentialItem
    let showsChevron: Bool

    var color: Color {
        switch item.state {
        case .plaintext: item.severity >= .high ? .red : .orange
        case .temporary: .orange
        case .helper, .passphrase, .hardware: Section.monitor.tint
        case .clean: .secondary
        case .unknown: .yellow
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Tag(text: item.state.rawValue, color: color).frame(width: 128, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(verbatim: item.tool).fontWeight(.medium)
                    Text(verbatim: item.displayPath).font(.callout.monospaced()).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Text(verbatim: item.detail).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if showsChevron { Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary) }
        }
        .padding(.vertical, 9)
        .contentShape(Rectangle())
    }
}

/// The short-lived replacement for each long-lived credential found, with the steps to switch.
struct ShortLivedCard: View {
    let advice: [ShortLivedCoach.Advice]
    @State private var open: Set<String> = []

    var body: some View {
        Card(title: "Switch to short-lived credentials", symbol: "timer") {
            Text("A stolen long-lived key works until someone notices. These replacements expire on their own, so a stolen copy soon stops working.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ForEach(advice) { a in
                DisclosureGroup(isExpanded: Binding(get: { open.contains(a.id) }, set: { if $0 { open.insert(a.id) } else { open.remove(a.id) } })) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(a.steps.enumerated()), id: \.offset) { n, step in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("\(n + 1).").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                                Text(LocalizedStringKey(step)).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Text("Lasts: " + a.lasts).font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.top, 6)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(a.tool + " → " + a.instead).font(.body.weight(.medium))
                        Text(verbatim: a.paths.joined(separator: ", ")).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}
