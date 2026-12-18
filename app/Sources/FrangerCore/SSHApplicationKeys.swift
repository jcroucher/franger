import Foundation

extension SSHInventory {
    /// Display evidence only. Never grant trust, suppress a finding or infer exclusive use from a path.
    public struct ApplicationUse: Codable, Hashable, Sendable {
        public let app: String
        public let purpose: String
        public let path: String
        public let endpoint: String?
        public let configured: Bool
        public var label: String { configured ? "\(app) · Application managed" : "\(app) · Possible app key" }
        public var warning: String { "Renaming or deleting these files could disrupt \(app) access." }
    }

    // Standard private identities, not entire application data folders.
    static let appIdentities = [
        ".orbstack/ssh/id_ed25519": "OrbStack",
        ".lima/_config/user": "Lima",
        ".colima/_lima/_config/user": "Colima",
        ".local/share/containers/podman/machine/machine": "Podman",
        ".ssh/google_compute_engine": "Google Cloud"
    ]

    static func applicationUses(_ cfg: ParsedConfig, home: String, files: [KeyFile]) -> [ApplicationUse] {
        var result: [ApplicationUse] = []
        for file in files where file.role != .certificate && !file.facts.isSymlink {
            let path = file.facts.path
            let base = file.role == .publicKey ? String(path.dropLast(4)) : path
            guard base.hasPrefix(home + "/"), !result.contains(where: { $0.path == base }) else { continue }
            let relative = String(base.dropFirst(home.count + 1))
            let vagrant = relative.wholeMatch(of: #/(?:[^/]+\/)*\.vagrant\/machines\/[^/]+\/[^/]+\/private_key/#) != nil
            guard let app = vagrant ? "Vagrant" : appIdentities[relative] else { continue }
            var endpoint: String?
            var configured = false
            let cloud = app == "Google Cloud"
            for identity in cfg.entries where identity.keyword == "identityfile" {
                guard let raw = identity.args.first, let location = expand(raw, home: home, environment: [:]),
                      location == base || location == base + ".pub",
                      case let .hosts(names) = identity.scope, names.count == 1, let alias = names.first,
                      !alias.contains("*"), !alias.contains("?"), !alias.hasPrefix("!") else { continue }
                // Keep each Host block separate, even when aliases repeat in the same file.
                let block = cfg.entries.filter { $0.path == identity.path && $0.block == identity.block }
                func value(_ option: String) -> String? { block.first { $0.keyword == option }?.args.first }
                if cloud {
                    configured = alias.hasSuffix(".internal") || value("hostkeyalias")?.hasPrefix("compute.") == true
                    if configured { break }
                    continue
                }
                guard let host = value("hostname"), ["127.0.0.1", "localhost", "::1"].contains(host),
                      let port = value("port").flatMap(UInt16.init), port > 0 else { continue }
                switch app {
                case "OrbStack": guard alias == "orb", port == 32222 else { continue }
                case "Lima": guard alias.hasPrefix("lima-") else { continue }
                case "Colima": guard alias == "colima" || alias.hasPrefix("colima-") else { continue }
                case "Podman": guard alias.hasPrefix("podman-") else { continue }
                default: break
                }
                configured = true
                endpoint = (host == "::1" ? "[::1]" : host) + ":\(port)"
                break
            }
            result.append(ApplicationUse(app: app, purpose: cloud ? "Compute Engine VM authentication" : "Local VM authentication",
                                         path: base, endpoint: endpoint, configured: configured))
        }
        return result
    }
}
