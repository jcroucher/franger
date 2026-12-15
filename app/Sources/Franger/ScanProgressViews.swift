import FrangerCore
import SwiftUI

/// What a page shows while the first scan runs: the step, a real progress bar, and the projects found so far.
struct ScanningPanel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let p = model.scanProgress
        VStack(spacing: 14) {
            ProgressView(value: p?.fraction ?? 0)
                .progressViewStyle(.linear)
                .frame(maxWidth: 440)
            Text(p?.step ?? "Starting the scan…")
                .font(.title3.weight(.semibold))
            if let detail = p?.detail {
                Text(detail).foregroundStyle(.secondary)
            }
            if let found = p?.projects, !found.isEmpty {
                Text("Found " + FoundList.text(found.map(\.name)))
                    .font(.callout).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 560)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36).padding(.horizontal, 24)
        .glass()
        .animation(.default, value: p?.sequence)
    }
}

/// A one-line version for pages that already show results while a new scan runs.
struct ScanProgressStrip: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.isScanning {
            let p = model.scanProgress
            HStack(spacing: 12) {
                ProgressView(value: p?.fraction ?? 0).progressViewStyle(.linear).frame(width: 180)
                Text(p?.step ?? "Starting the scan…").font(.callout)
                if let d = p?.detail { Text(d).font(.callout).foregroundStyle(.secondary) }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16).padding(.vertical, 10)
            .glass()
        }
    }
}

/// ContentUnavailableView, centred across the page. Inside a leading-aligned stack it otherwise takes only its
/// ideal width and sits against the left edge.
struct EmptyState: View {
    let title: String
    let symbol: String
    var description: String?

    var body: some View {
        ContentUnavailableView(title, systemImage: symbol, description: description.map { Text($0) })
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
    }
}

enum FoundList {
    static func text(_ names: [String], limit: Int = 6) -> String {
        let shown = names.prefix(limit).joined(separator: ", ")
        return names.count > limit ? shown + " and \(names.count - limit) more" : shown
    }
}
