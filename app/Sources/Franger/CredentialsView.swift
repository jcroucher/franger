import FrangerCore
import SwiftUI

/// Credential inventory (PLAN §5.2): what's stored in the home folder and how well it's protected.
struct CredentialsView: View {
    @Environment(AppModel.self) private var model

    var items: [CredentialItem] { model.result?.credentials ?? [] }
    var exposed: [CredentialItem] {
        items.filter(\.state.isExposed).sorted { ($0.severity, $1.displayPath) > ($1.severity, $0.displayPath) }
    }
    var protected: [CredentialItem] { items.filter { [.helper, .passphrase, .hardware].contains($0.state) } }
    var other: [CredentialItem] { items.filter { $0.state == .unknown || $0.state == .clean } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Credentials", subtitle: "Tokens, keys and logins stored in your home folder, and how well each one is protected.")
                if model.result == nil {
                    ContentUnavailableView("Scanning…", systemImage: "hourglass")
                } else if items.isEmpty {
                    ContentUnavailableView("No credential files found", systemImage: "checkmark.shield",
                                           description: Text("None of the well-known credential locations exist in your home folder."))
                } else {
                    HStack(spacing: 12) {
                        stat("\(exposed.count)", "in plain text", exposed.isEmpty ? Section.monitor.tint : Section.secrets.tint)
                        stat("\(protected.count)", "protected", Section.monitor.tint)
                        stat("\(other.filter { $0.state == .unknown }.count)", "couldn't check", .secondary)
                    }
                    if !exposed.isEmpty {
                        Card(title: "Stored in plain text", symbol: "exclamationmark.triangle") { rows(exposed, tappable: true) }
                    }
                    if !protected.isEmpty {
                        Card(title: "Protected", symbol: "checkmark.shield") { rows(protected, tappable: false) }
                    }
                    if !other.isEmpty {
                        Card(title: "Nothing found or couldn't check", symbol: "questionmark.folder") { rows(other, tappable: true) }
                    }
                }
                Label("Franger reads these files to count what's in them and never stores or shows a value. It checks well-known locations only, doesn't test whether a credential still works, and can't see copies made before. A protected file can still be read by any program running as you: moving secrets to the Keychain, a helper or a hardware key is what stops a stealer.",
                      systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 32).padding(.vertical, 28)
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
