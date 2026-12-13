import AppKit
import FrangerMonitor
import SwiftUI

/// Incident mode (PLAN §5.6): one attack's alerts as an ordered checklist. Franger runs none of the commands.
struct ResponseSheet: View {
    let plan: ResponsePlan
    @Environment(\.dismiss) private var dismiss
    @State private var done: Set<String> = []
    @State private var exportNote: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: plan.headline).font(.title2.weight(.semibold))
                Text(verbatim: plan.summary).foregroundStyle(.secondary)
            }
            .padding(20)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(Array(plan.steps.enumerated()), id: \.element.id) { n, step in
                        StepView(number: n + 1, step: step, done: done.contains(step.id)) {
                            if done.contains(step.id) { done.remove(step.id) } else { done.insert(step.id) }
                        }
                    }
                    Label(plan.limits, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(20)
            }
            Divider()
            HStack {
                if let exportNote { Text(verbatim: exportNote).font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button("Export…") { export() }
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
    }

    func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "franger-incident-\(plan.start.formatted(.iso8601.year().month().day())).md"
        panel.allowedContentTypes = [.init(filenameExtension: "md") ?? .plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try IncidentResponse.markdown(plan).write(to: url, atomically: true, encoding: .utf8)
            exportNote = "Saved to \(url.lastPathComponent)"
        } catch {
            exportNote = "Couldn't save: \(error.localizedDescription)"
        }
    }
}

struct StepView: View {
    let number: Int
    let step: ResponsePlan.Step
    let done: Bool
    let toggle: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Button(action: toggle) {
                Image(systemName: done ? "checkmark.circle.fill" : "\(number).circle")
                    .font(.title2).foregroundStyle(done ? Section.monitor.tint : .secondary)
            }
            .buttonStyle(.plain)
            .help(done ? "Mark as not done" : "Mark as done")
            VStack(alignment: .leading, spacing: 6) {
                Text(step.title).font(.headline).strikethrough(done, color: .secondary)
                Text(step.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if !step.items.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(step.items, id: \.self) { Text(verbatim: $0).font(.callout.monospaced()).textSelection(.enabled) }
                    }
                }
                ForEach(step.commands, id: \.self) { CommandText($0) }
                if !step.links.isEmpty {
                    HStack(spacing: 14) {
                        ForEach(step.links, id: \.url) { l in
                            if let url = URL(string: l.url) { Link(l.title, destination: url).font(.callout) }
                        }
                    }
                }
            }
            .opacity(done ? 0.6 : 1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glass()
    }
}
