import FrangerCore
import SwiftUI

struct SystemAuditView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let r = model.result
        ScrollViewReader { proxy in
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "System Audit", subtitle: "Read-only checks of this Mac's security settings. Unknown is never treated as safe.")
                Card(title: "Security settings", symbol: "lock.shield", auditKey: "system") {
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
                ForEach(r?.auditSections ?? []) { section in
                    if section.key == "canaries" { DecoyCard().id(section.key) }
                    else { AuditSectionCard(section: section).id(section.key) }
                }
            }
            .padding(28)
        }
        // Developer screenshots (DevSnapshots) scroll here to capture the cards below the fold.
        .onReceive(NotificationCenter.default.publisher(for: .init("FrangerScrollToAuditAreas"))) { n in
            proxy.scrollTo(n.object as? String ?? "startup", anchor: .top)
        }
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
        Card(title: "Listening services", symbol: "network", auditKey: "system") {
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
        Card(title: "Launch agents & daemons", symbol: "bolt.horizontal.circle", auditKey: "system") {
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

/// Persistence, privacy permissions and browser extensions (PLAN §5.4): findings, then the inventory.
struct AuditSectionCard: View {
    let section: AuditSection
    @Environment(AppModel.self) private var model
    @State private var showAll = false

    var body: some View {
        Card(title: section.title, symbol: section.symbol, auditKey: section.key) {
            if section.key == "browser" {
                Text("Checks every minute while Franger is running. Safari extensions aren’t covered.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if case let .unavailable(reason) = section.coverage {
                Label(reason, systemImage: "questionmark.circle").foregroundStyle(.yellow)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(section.summary).foregroundStyle(.secondary)
                if !section.findings.isEmpty {
                    VStack(spacing: 0) {
                        ForEach(section.findings) { f in
                            Button { model.selectedFinding = f } label: { FindingRow(finding: f) }.buttonStyle(.plain)
                        }
                    }
                    Divider()
                }
                // Anything flagged first, so it's never hidden behind "Show all".
                let sorted = section.entries.filter { !$0.flags.isEmpty } + section.entries.filter(\.flags.isEmpty)
                let visible = showAll ? sorted : Array(sorted.prefix(max(8, section.entries.filter { !$0.flags.isEmpty }.count)))
                VStack(spacing: 0) {
                    ForEach(visible) { e in
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Image(systemName: e.flags.isEmpty ? "circle.fill" : "exclamationmark.triangle.fill")
                                .font(e.flags.isEmpty ? .system(size: 6) : .callout)
                                .foregroundStyle(e.flags.isEmpty ? Color.secondary : .orange)
                                .frame(width: 18)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(verbatim: e.title).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                                Text(verbatim: e.detail).font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                if !e.flags.isEmpty {
                                    Text(verbatim: e.flags.joined(separator: " · ")).font(.caption).foregroundStyle(.orange)
                                }
                            }
                            Spacer()
                            Tag(text: e.tag)
                        }
                        .padding(.vertical, 5)
                    }
                }
                if sorted.count > visible.count || showAll {
                    Button(showAll ? "Show fewer" : "Show all \(sorted.count)") { withAnimation { showAll.toggle() } }
                        .buttonStyle(.link)
                }
                if case let .partial(gap) = section.coverage {
                    Label(gap, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if section.key == "deps", !section.entries.isEmpty { VulnerabilityDataBar(section: section) }
        }
    }
}

/// Dependency checks run offline against OSV's databases; this downloads them, only when the user asks.
struct VulnerabilityDataBar: View {
    let section: AuditSection
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 4) {
            bar
            Toggle("Refresh the data daily (sends only ecosystem names); lockfile changes are re-checked automatically", isOn: $model.dailyVulnerabilityData)
                .toggleStyle(.checkbox).font(.caption).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                Toggle("Ask npm and RubyGems about new and direct dependencies: release age, takedowns, provenance (sends package names only)", isOn: $model.registryChecks)
                    .toggleStyle(.checkbox).font(.caption).foregroundStyle(.secondary)
                if model.checkingDependencies {
                    ProgressView().controlSize(.mini)
                    Text("Checking…").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var bar: some View {
        let needed = section.findings.contains { $0.rule == "deps.no-data" || $0.rule == "deps.stale-data" }
        return HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "arrow.down.circle").foregroundStyle(.secondary)
            Text(model.vulnerabilityDataStatus
                 ?? "Checks run offline. Downloading the data sends only ecosystem names (such as npm) to osv.dev's public storage, never your packages.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer()
            if model.isUpdatingVulnerabilityData {
                ProgressView().controlSize(.small)
            } else {
                Button(needed ? "Download vulnerability data" : "Update vulnerability data") { model.updateVulnerabilityData() }
                    .disabled(model.isScanning)
            }
        }
        .padding(.top, 4)
    }
}

struct AuditRefreshButton: View {
    @Environment(AppModel.self) private var model
    let key: String
    var onStart: (() -> Void)? = nil

    var body: some View {
        let dependencies = key == "deps"
        let busy = dependencies ? model.checkingDependencies : model.refreshingAudits.contains(key)
        if !busy, let date = model.auditChecked[key] {
            Text("Checked \(date, style: .time)").font(.caption).foregroundStyle(.secondary)
        }
        Button {
            if dependencies { model.recheckDependencies() }
            else { model.refreshAudit(key) }
            onStart?()
        } label: {
            Label(busy ? "Checking…" : "Check again", systemImage: "arrow.clockwise")
        }
        .controlSize(.small)
        .disabled(busy || model.isScanning || model.result == nil)
        .help(key == "system" ? "Refresh security settings, listening services and launch items." : "Refresh this section.")
    }
}
