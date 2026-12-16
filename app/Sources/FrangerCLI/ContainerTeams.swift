import AppKit
import FrangerMonitor
import Security

/// Which developer team owns a sandbox container: the team that signed the installed app with that bundle ID.
/// Every copy macOS knows of must agree (a look-alike app registered under the same ID by another team makes it
/// ambiguous, and then nobody counts as the owner). Looked up once per container and cached.
final class ContainerTeams: @unchecked Sendable {
    private let lock = NSLock()
    private var cache: [String: String?] = [:]

    func team(of container: String) -> String? {
        lock.lock()
        if let hit = cache[container] { lock.unlock(); return hit }
        lock.unlock()
        let urls = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: container)
        let teams = Set(urls.map(Self.teamID(ofApp:)))
        let team: String? = teams.count == 1 ? teams.first! : nil // no app, unsigned copies, or disagreement: nil
        lock.lock(); cache[container] = team; lock.unlock()
        return team
    }

    /// The team of a validly signed app (Developer ID or App Store), or nil.
    static func teamID(ofApp url: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }
}
