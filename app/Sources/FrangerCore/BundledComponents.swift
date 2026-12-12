import CryptoKit
import Foundation

/// Third-party components shipped inside Franger.app (scripts/vendor.sh), with the SHA-256 each file had when it
/// was bundled. Franger checks a file against that hash before using it, so a modified copy isn't run.
public enum BundledComponents {
    public struct Component: Sendable, Codable, Identifiable {
        public var id: String { name }
        public let name: String
        public let version: String
        public let source: String
        public let licence: String
        public let file: String          // relative to the app bundle
        public let sha256: String
        public let upstreamSha256: String?
    }

    public enum State: Sendable, Equatable {
        case verified, modified, missing
    }

    /// The manifest of the running app, or empty when not running from a built app (e.g. `swift run`).
    public static func manifest(bundle: Bundle = .main) -> [Component] {
        guard let url = bundle.url(forResource: "components", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let list = try? JSONDecoder().decode([Component].self, from: data) else { return [] }
        return list
    }

    public static func path(of c: Component, bundle: Bundle = .main) -> String {
        bundle.bundlePath + "/" + c.file
    }

    public static func check(_ c: Component, bundle: Bundle = .main) -> State {
        guard let digest = sha256(ofFileAt: path(of: c, bundle: bundle)) else { return .missing }
        return digest == c.sha256.lowercased() ? .verified : .modified
    }

    /// The bundled component whose file is `path`, if any.
    public static func component(at path: String, bundle: Bundle = .main) -> Component? {
        manifest(bundle: bundle).first { self.path(of: $0, bundle: bundle) == path }
    }

    static func sha256(ofFileAt path: String) -> String? {
        guard let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        var hasher = SHA256()
        while let chunk = try? h.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
