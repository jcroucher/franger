import FrangerCore
import SwiftUI

struct SystemAuditView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let r = model.result
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "System Audit", subtitle: "Read-only checks of this Mac's security settings. Unknown is never treated as safe.")
                Card(title: "Security settings", symbol: "lock.shield") {
                    if let checks = r?.auditChecks {
                        VStack(spacing: 0) {
                            ForEach(checks) { c in
                                CheckRow(check: c)
                                if c.id != checks.last?.id { Divider() }
                            }
                        }
                    } else { ProgressView() }
                }
                ListenersCard(listeners: r?.listeners ?? [], findings: model.findings.filter { $0.category == .network })
                LaunchItemsCard(items: r?.launchItems ?? [])
            }
            .padding(28)
        }
        .sheet(item: Binding(get: { model.selectedFinding }, set: { model.selectedFinding = $0 })) { f in
            FindingDetail(finding: f).frame(width: 560).padding(4)
        }
    }
}

struct CheckRow: View {
    let check: AuditCheck
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(.snappy) { expanded.toggle() } } label: {
                HStack(spacing: 12) {
                    Image(systemName: check.status.symbol).foregroundStyle(check.status.color).font(.title3).frame(width: 24)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(check.title).fontWeight(.medium)
                        Text(check.evidence).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer()
                    Text(check.status.label).font(.callout).foregroundStyle(check.status.color)
                    Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary).rotationEffect(.degrees(expanded ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if expanded {
                VStack(alignment: .leading, spacing: 6) {
                    Text(check.why)
                    if check.status != .pass { Text(.init("**What to do:** " + check.recommendation)) }
                }
                .font(.callout)
                .padding(.leading, 36)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 9)
    }
}

struct ListenersCard: View {
    let listeners: [ListeningService]
    let findings: [Finding]
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(title: "Listening services", symbol: "network") {
            if !findings.isEmpty {
                VStack(spacing: 0) {
                    ForEach(findings) { f in
                        Button { model.selectedFinding = f } label: { FindingRow(finding: f) }.buttonStyle(.plain)
                    }
                }
                Divider()
            }
            let shown = listeners.filter { $0.isAllInterfaces || $0.knownService != nil }
            if shown.isEmpty {
                Text("No services listening on all interfaces.").foregroundStyle(.secondary)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    GridRow {
                        Text("Process").gridColumnAlignment(.leading)
                        Text("Port")
                        Text("Bound to")
                        Text("Service")
                    }
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    ForEach(shown) { s in
                        GridRow {
                            Text(s.command)
                            Text(verbatim: String(s.port)).monospacedDigit()
                            Text(s.isAllInterfaces ? "all interfaces" : s.address)
                                .foregroundStyle(s.isAllInterfaces ? .orange : .secondary)
                            Text(s.knownService ?? "—").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Text("Shows processes running as you; services owned by other users need elevated access (coverage gap).")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct LaunchItemsCard: View {
    let items: [LaunchItem]
    @State private var showAll = false

    var body: some View {
        Card(title: "Launch agents & daemons", symbol: "bolt.horizontal.circle") {
            Text("\(items.count) items start automatically. Apple's own items in /System are not listed.")
                .foregroundStyle(.secondary)
            let visible = showAll ? items : Array(items.prefix(8))
            VStack(spacing: 0) {
                ForEach(visible) { item in
                    HStack(spacing: 10) {
                        Image(systemName: item.suspiciousReasons.isEmpty ? "circle.fill" : "exclamationmark.triangle.fill")
                            .font(item.suspiciousReasons.isEmpty ? .system(size: 6) : .callout)
                            .foregroundStyle(item.suspiciousReasons.isEmpty ? Color.secondary : .orange)
                            .frame(width: 18)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.label).fontWeight(.medium)
                            Text(item.program ?? "no program").font(.caption.monospaced()).foregroundStyle(.secondary)
                                .lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        if !item.suspiciousReasons.isEmpty {
                            Text(item.suspiciousReasons.joined(separator: ", ")).font(.caption).foregroundStyle(.orange)
                        }
                        Tag(text: item.scope.rawValue)
                    }
                    .padding(.vertical, 5)
                }
            }
            if items.count > 8 {
                Button(showAll ? "Show fewer" : "Show all \(items.count)") { withAnimation { showAll.toggle() } }
                    .buttonStyle(.link)
            }
        }
    }
}
