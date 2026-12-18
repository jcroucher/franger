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
            .background(color.opacity(0.16), in: Capsule())
    }
}

struct Card<Content: View>: View {
    var title: String?
    var symbol: String?
    var auditKey: String? = nil
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let title {
                HStack(spacing: 8) {
                    if let symbol { Image(systemName: symbol).foregroundStyle(.secondary) }
                    Text(title).font(.system(size: 15, weight: .semibold, design: .rounded))
                    if let auditKey {
                        Spacer()
                        AuditRefreshButton(key: auditKey)
                    }
                }
            }
            content
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glass()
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

    @Environment(\.currentSection) private var section

    var body: some View {
        HStack(alignment: .center, spacing: 16) {
            IconTile(symbol: section.symbol, colors: section.colors, size: 46)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 28, weight: .bold, design: .rounded))
                if let subtitle { Text(subtitle).font(.callout).foregroundStyle(.secondary) }
            }
            Spacer()
            if let art = Brand.screen(section) {
                // The screen's illustration, faded at the edges into the backdrop.
                Image(nsImage: art).resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                    .frame(height: 150)
                    .mask(RadialGradient(colors: [.black, .black, .clear], center: .center, startRadius: 0, endRadius: 100))
                    .padding(.vertical, -20) // let it overhang the header a little instead of pushing the page down
            }
            accessory
        }
        .padding(.bottom, 4)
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
                        IconTile(symbol: section.symbol, colors: section.colors, size: 48)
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
            .background(Color.black.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.white.opacity(0.06)))
    }
}
