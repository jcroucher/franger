import AppKit
import SwiftUI

/// Franger's look: a dark, full-bleed window whose backdrop takes on the colour of the current section, frosted
/// glass panels on top, and gradient icon tiles. Every page gets it through the shared components (PageHeader,
/// Card, Tile, …), so pages only need to use those.
enum Theme {
    static let corner: CGFloat = 18
    static let panelFill = Color.white.opacity(0.055)
    static let panelStroke = Color.white.opacity(0.09)
    static let base = Color(red: 0.055, green: 0.06, blue: 0.11)
}

extension Section {
    /// Two-stop gradient for the section's icon tile and backdrop glow.
    var colors: [Color] {
        switch self {
        case .overview: [Color(red: 0.25, green: 0.85, blue: 0.80), Color(red: 0.24, green: 0.42, blue: 0.98)]
        case .projects: [Color(red: 0.35, green: 0.70, blue: 1.00), Color(red: 0.30, green: 0.33, blue: 0.95)]
        case .secrets: [Color(red: 1.00, green: 0.62, blue: 0.30), Color(red: 0.96, green: 0.27, blue: 0.48)]
        case .credentials: [Color(red: 1.00, green: 0.78, blue: 0.40), Color(red: 0.90, green: 0.38, blue: 0.30)]
        case .monitor: [Color(red: 0.40, green: 0.92, blue: 0.55), Color(red: 0.10, green: 0.62, blue: 0.62)]
        case .audit: [Color(red: 0.36, green: 0.86, blue: 1.00), Color(red: 0.20, green: 0.50, blue: 0.90)]
        case .history: [Color(red: 0.75, green: 0.55, blue: 1.00), Color(red: 0.45, green: 0.30, blue: 0.95)]
        case .components: [Color(red: 1.00, green: 0.80, blue: 0.35), Color(red: 0.92, green: 0.50, blue: 0.20)]
        case .policies: [Color(red: 1.00, green: 0.45, blue: 0.70), Color(red: 0.65, green: 0.30, blue: 0.95)]
        case .settings: [Color(red: 0.70, green: 0.74, blue: 0.82), Color(red: 0.42, green: 0.46, blue: 0.56)]
        }
    }

    var tint: Color { colors[0] }
}

/// The current section, so shared components (PageHeader, empty states) can match its colours.
private struct CurrentSectionKey: EnvironmentKey { static let defaultValue: Section = .overview }
extension EnvironmentValues {
    var currentSection: Section {
        get { self[CurrentSectionKey.self] }
        set { self[CurrentSectionKey.self] = newValue }
    }
}

/// Deep navy with two soft glows in the section's colours. Cross-fades when the section changes.
struct Backdrop: View {
    let section: Section

    var body: some View {
        ZStack {
            Theme.base
            RadialGradient(colors: [section.colors[1].opacity(0.55), .clear], center: UnitPoint(x: 0.85, y: -0.05),
                           startRadius: 0, endRadius: 720)
            RadialGradient(colors: [section.colors[0].opacity(0.28), .clear], center: UnitPoint(x: 0.15, y: 1.1),
                           startRadius: 0, endRadius: 620)
            LinearGradient(colors: [.clear, .black.opacity(0.25)], startPoint: .top, endPoint: .bottom)
        }
        .id(section)
        .transition(.opacity)
        .animation(.easeInOut(duration: 0.45), value: section)
        .ignoresSafeArea()
    }
}

/// A rounded square filled with a gradient and a white glyph, like a small app icon.
struct IconTile: View {
    let symbol: String
    let colors: [Color]
    var size: CGFloat = 28

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
            .fill(LinearGradient(colors: colors, startPoint: .topLeading, endPoint: .bottomTrailing))
            .overlay(
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .fill(LinearGradient(colors: [.white.opacity(0.35), .clear], startPoint: .top, endPoint: .center))
                    .blendMode(.softLight)
            )
            .overlay(Image(systemName: symbol).font(.system(size: size * 0.5, weight: .semibold)).foregroundStyle(.white)
                .shadow(color: .black.opacity(0.2), radius: 1, y: 1))
            .frame(width: size, height: size)
            .shadow(color: colors.last!.opacity(0.45), radius: size * 0.22, y: size * 0.08)
    }
}

/// Frosted glass panel.
struct Glass: ViewModifier {
    var corner: CGFloat = Theme.corner
    var highlighted = false

    func body(content: Content) -> some View {
        content
            .background {
                RoundedRectangle(cornerRadius: corner, style: .continuous).fill(.ultraThinMaterial).opacity(0.55)
                RoundedRectangle(cornerRadius: corner, style: .continuous).fill(Theme.panelFill)
            }
            .overlay(RoundedRectangle(cornerRadius: corner, style: .continuous)
                .strokeBorder(highlighted ? Color.white.opacity(0.22) : Theme.panelStroke))
            .clipShape(RoundedRectangle(cornerRadius: corner, style: .continuous))
    }
}

extension View {
    func glass(corner: CGFloat = Theme.corner, highlighted: Bool = false) -> some View {
        modifier(Glass(corner: corner, highlighted: highlighted))
    }
}

/// Large pill button with a gradient fill, for the one main action on a page.
struct PillButtonStyle: ButtonStyle {
    var colors: [Color]
    var prominent = true
    var compact = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: compact ? 12 : 14, weight: .semibold, design: .rounded))
            .padding(.horizontal, compact ? 14 : 20).padding(.vertical, compact ? 6 : 10)
            .foregroundStyle(.white)
            .background {
                if prominent {
                    Capsule().fill(LinearGradient(colors: colors, startPoint: .leading, endPoint: .trailing))
                        .shadow(color: colors.last!.opacity(0.5), radius: 10, y: 4)
                } else {
                    Capsule().fill(Color.white.opacity(0.1)).overlay(Capsule().strokeBorder(Color.white.opacity(0.15)))
                }
            }
            .opacity(enabled ? 1 : 0.45)
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .animation(.spring(duration: 0.2), value: configuration.isPressed)
    }
}

/// Lifts a card slightly under the pointer.
struct HoverLift: ViewModifier {
    @State private var hover = false
    func body(content: Content) -> some View {
        content
            .scaleEffect(hover ? 1.015 : 1)
            .shadow(color: .black.opacity(hover ? 0.3 : 0), radius: 16, y: 8)
            .animation(.spring(duration: 0.25), value: hover)
            .onHover { hover = $0 }
    }
}

extension View {
    func hoverLift() -> some View { modifier(HoverLift()) }
}

/// Brand artwork bundled with the app (Sources/Franger/Resources).
enum Brand {
    static func image(_ name: String) -> NSImage? {
        guard let url = ["heic", "png"].lazy.compactMap({ Bundle.module.url(forResource: name, withExtension: $0, subdirectory: "Resources") }).first
        else { return nil }
        return NSImage(contentsOf: url)
    }

    static let appIcon = image("AppIconArtwork")
    static let mark = image("FrangerMark")
    static let lockup = image("FrangerLockup")
    static let heroScanning = image("HeroScanning")
    static let heroProtected = image("HeroProtected")
    /// Menu bar icons: black on transparent, so macOS tints them for light, dark and highlighted menu bars.
    static let menuBar = template("MenuBarIconTemplate")
    static let menuBarAlert = template("MenuBarIconAlertTemplate")

    /// A template image from a PNG with an @2x copy beside it (Bundle.image(forResource:) joins the two).
    private static func template(_ name: String) -> NSImage? {
        guard let dir = Bundle.module.resourceURL?.appendingPathComponent("Resources"),
              let image = Bundle(url: dir)?.image(forResource: name) ?? Bundle.module.image(forResource: name) else { return nil }
        image.isTemplate = true
        image.size = NSSize(width: 18, height: 18)
        return image
    }

    /// Per-screen illustration, if one has been added (Resources/Brand/screen-<key>.webp → Screen-<key>.heic).
    static func screen(_ section: Section) -> NSImage? { screens[section] ?? nil }
    private static let screens: [Section: NSImage?] = Dictionary(uniqueKeysWithValues: Section.allCases.map { ($0, image("Screen-" + $0.artKey)) })
}

extension Section {
    /// File-name key for the section's artwork: screen-<key>.webp.
    var artKey: String {
        switch self {
        case .overview: "overview"
        case .projects: "projects"
        case .secrets: "secrets"
        case .credentials: "credentials"
        case .monitor: "monitor"
        case .audit: "audit"
        case .history: "history"
        case .components: "components"
        case .policies: "authentication"
        case .settings: "settings"
        }
    }
}

/// A bundled image, or nothing if it is missing (a development build without resources).
struct BrandImage: View {
    let image: NSImage?
    var body: some View {
        if let image { Image(nsImage: image).resizable().interpolation(.high).aspectRatio(contentMode: .fit) }
    }
}
