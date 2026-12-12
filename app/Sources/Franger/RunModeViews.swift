import FrangerMonitor
import SwiftUI

extension RunMode {
    var color: Color {
        switch self {
        case .full: .green
        case .developer: .orange
        case .reduced: .yellow
        }
    }

    var symbol: String {
        switch self {
        case .full: "checkmark.shield.fill"
        case .developer: "hammer.fill"
        case .reduced: "shield.lefthalf.filled"
        }
    }
}

/// One line: the mode now in effect, for pages that depend on it.
struct ModeLine: View {
    let mode: RunMode

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: mode.symbol).foregroundStyle(mode.color)
            Text(mode.title).fontWeight(.semibold)
            Text("·").foregroundStyle(.tertiary)
            Text(mode == .reduced ? "warns after the fact; can't block" : "native Endpoint Security client")
                .foregroundStyle(.secondary)
        }
        .font(.callout)
    }
}

/// Settings card: which of the three run modes is in effect, what each feature does in it, and how to get more.
struct RunModeCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let mode = model.monitor.runMode
        Card(title: "How Franger is running", symbol: mode.symbol) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Tag(text: mode.title, color: mode.color)
                if mode != .full, model.monitor.sipEnabled == false {
                    Tag(text: "SIP is off", color: .orange)
                }
            }
            Text(mode.summary).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                GridRow {
                    Text("Feature"); Text("Now"); Text("With the native client (when built)")
                }
                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Divider().gridCellUnsizedAxes(.horizontal)
                ForEach(ModeFeature.all) { f in
                    GridRow(alignment: .firstTextBaseline) {
                        Text(f.name).fontWeight(.medium).fixedSize(horizontal: false, vertical: true)
                        if let m = f.milestone {
                            Label("Not built yet (\(m))", systemImage: "clock").font(.callout).foregroundStyle(.tertiary)
                        } else {
                            support(f.support(in: mode))
                        }
                        support(f.support(in: .full))
                    }
                }
            }

            if mode != .full {
                VStack(alignment: .leading, spacing: 6) {
                    Text(mode == .reduced ? "To get the native client" : "To get full protection")
                        .font(.callout.weight(.semibold))
                    ForEach(targets(from: mode), id: \.self) { target in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(target.title).font(.callout.weight(.medium))
                            ForEach(target.requirements, id: \.self) { r in
                                Label(r, systemImage: "arrow.right.circle").font(.callout).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
                .padding(.top, 4)
            }
        }
    }

    /// Full mode is always the recommendation; developer mode is offered only from reduced.
    func targets(from mode: RunMode) -> [RunMode] {
        mode == .reduced ? [.full, .developer] : [.full]
    }

    func support(_ s: ModeFeature.Support) -> some View {
        let (symbol, color): (String, Color) = switch s.level {
        case .full: ("checkmark.circle.fill", .green)
        case .partial: ("exclamationmark.circle.fill", .yellow)
        case .unavailable: ("xmark.circle.fill", .red)
        }
        return Label {
            Text(s.text).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: symbol).foregroundStyle(color)
        }
        .font(.callout)
    }
}
