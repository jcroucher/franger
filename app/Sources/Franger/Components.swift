import FrangerCore
import SwiftUI

extension Severity {
    var color: Color {
        switch self {
        case .critical: .red
        case .high: .orange
        case .medium: .yellow
        case .low: .blue
        case .info: .gray
        }
    }
}

extension CheckStatus {
    var symbol: String {
        switch self {
        case .pass: "checkmark.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .fail: "xmark.octagon.fill"
        case .unknown: "questionmark.circle"
        }
    }

    var color: Color {
        switch self {
        case .pass: .green
        case .warning: .orange
        case .fail: .red
        case .unknown: .secondary
        }
    }

    var label: String {
        switch self {
        case .pass: "OK"
        case .warning: "Attention"
        case .fail: "Failing"
        case .unknown: "Unknown"
        }
    }
}

struct SeverityBadge: View {
    let severity: Severity
    var body: some View {
        Text(severity.label.uppercased())
            .font(.system(size: 10, weight: .bold, design: .rounded))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .foregroundStyle(severity == .medium ? Color.black.opacity(0.75) : .white)
            .background(severity.color.gradient, in: Capsule())
    }
}

struct Tag: View {
    let text: String
    var color: Color = .secondary
    var body: some View {
        Text(text)
            .font(.caption)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .foregroundStyle(color)
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
    }
}

struct Card<Content: View>: View {
    var title: String?
    var symbol: String?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let title {
                Label(title, systemImage: symbol ?? "")
                    .labelStyle(symbol == nil ? AnyLabelStyle(.titleOnly) : AnyLabelStyle(.titleAndIcon))
                    .font(.headline)
            }
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator.opacity(0.5)))
    }
}

struct AnyLabelStyle: LabelStyle {
    private let make: (Configuration) -> AnyView
    init<S: LabelStyle>(_ style: S) { make = { AnyView(style.makeBody(configuration: $0)) } }
    func makeBody(configuration: Configuration) -> some View { make(configuration) }
}

struct PageHeader<Accessory: View>: View {
    let title: String
    var subtitle: String?
    @ViewBuilder var accessory: Accessory

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.largeTitle.weight(.semibold))
                if let subtitle { Text(subtitle).foregroundStyle(.secondary) }
            }
            Spacer()
            accessory
        }
    }
}

extension PageHeader where Accessory == EmptyView {
    init(title: String, subtitle: String? = nil) {
        self.init(title: title, subtitle: subtitle) { EmptyView() }
    }
}

/// For modules that arrive in later milestones: say plainly what is and isn't there.
struct PlannedModuleView: View {
    let section: Section
    let milestone: String
    let summary: String
    let points: [String]
    var footnote: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: section.rawValue) { Tag(text: "Planned · \(milestone)", color: .purple) }
                Card {
                    HStack(alignment: .top, spacing: 16) {
                        Image(systemName: section.symbol)
                            .font(.system(size: 34, weight: .light))
                            .foregroundStyle(.purple.gradient)
                            .frame(width: 48)
                        VStack(alignment: .leading, spacing: 10) {
                            Text(summary).font(.title3)
                            ForEach(points, id: \.self) { p in
                                Label(p, systemImage: "circle.fill")
                                    .labelStyle(BulletLabelStyle())
                            }
                        }
                    }
                }
                if let footnote {
                    Text(footnote).font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(28)
        }
    }
}

struct BulletLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("•").foregroundStyle(.secondary)
            configuration.title
        }
    }
}

/// A copyable shell command.
struct CommandText: View {
    let command: String
    init(_ command: String) { self.command = command }
    var body: some View {
        Text(verbatim: command)
            .font(.callout.monospaced()).textSelection(.enabled)
            .padding(8).frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
    }
}
