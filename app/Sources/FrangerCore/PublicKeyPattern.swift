import Foundation

/// Only a complete value in a provider-specific variable qualifies. Never store the matched value.
public enum PublicKeyPattern: String, CaseIterable, Sendable, Codable {
    case stripe, clerk, supabase, mapbox, googleMaps

    public var title: String {
        switch self {
        case .stripe: "Stripe publishable keys"
        case .clerk: "Clerk publishable keys"
        case .supabase: "Supabase publishable keys"
        case .mapbox: "Mapbox public tokens"
        case .googleMaps: "Google Maps browser keys"
        }
    }

    public var detail: String {
        switch self {
        case .stripe: "STRIPE_PK or STRIPE_PUBLISHABLE_KEY with pk_live_ or pk_test_."
        case .clerk: "CLERK_PUBLISHABLE_KEY with pk_live_ or pk_test_."
        case .supabase: "SUPABASE_PUBLISHABLE_KEY with sb_publishable_. Check row-level security policies."
        case .mapbox: "MAPBOX_TOKEN or MAPBOX_ACCESS_TOKEN with pk. Review scopes and URL restrictions."
        case .googleMaps: "Only explicitly client-side GOOGLE_MAPS keys. Confirm website and API restrictions first. Franger can’t verify these or prevent billing abuse."
        }
    }

    public var documentation: String {
        switch self {
        case .stripe: "https://docs.stripe.com/keys"
        case .clerk: "https://clerk.com/docs/guides/development/clerk-environment-variables"
        case .supabase: "https://supabase.com/docs/guides/getting-started/api-keys"
        case .mapbox: "https://docs.mapbox.com/help/getting-started/access-tokens/"
        case .googleMaps: "https://developers.google.com/maps/api-security-best-practices"
        }
    }

    static func match(name: String, value: String) -> Self? {
        let key = name.uppercased()
        func named(_ suffix: String) -> Bool { key == suffix || key.hasSuffix("_" + suffix) }
        if value.hasPrefix("pk_") {
            if (named("STRIPE_PK") || named("STRIPE_PUBLISHABLE_KEY") || named("STRIPE_PUBLIC_KEY")),
               value.wholeMatch(of: #/pk_(live|test)_[A-Za-z0-9]+/#) != nil { return .stripe }
            if named("CLERK_PUBLISHABLE_KEY"), value.wholeMatch(of: #/pk_(live|test)_[A-Za-z0-9_-]+={0,2}/#) != nil { return .clerk }
        }
        if named("SUPABASE_PUBLISHABLE_KEY"), value.wholeMatch(of: #/sb_publishable_[A-Za-z0-9_-]+/#) != nil { return .supabase }
        if (named("MAPBOX_ACCESS_TOKEN") || named("MAPBOX_TOKEN") || named("MAPBOX_PUBLIC_TOKEN")),
           value.wholeMatch(of: #/pk\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/#) != nil { return .mapbox }
        if value.hasPrefix("AIza"),
           key.wholeMatch(of: #/(?:(?:VUE_APP|VITE|NEXT_PUBLIC|PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY)_GOOGLE_MAPS_(?:API_)?KEY|GOOGLE_MAPS_(?:BROWSER|JS|JAVASCRIPT)_(?:API_)?KEY)/#) != nil,
           value.wholeMatch(of: #/AIza[A-Za-z0-9_-]{35}/#) != nil { return .googleMaps }
        return nil
    }
}

/// Retain counts and names for reversible filtering of saved findings, including duplicate variable names.
struct PublicKeySummary: Hashable, Codable, Sendable {
    let plaintext: Int
    let likely: [String]
    let matches: [String: [String]]
}

extension ScanSettings {
    func applyPublicKeyPatterns(to result: inout ScanResult) {
        let byName = Dictionary(grouping: ignoredEnvPairs, by: \.name)
        var paths = Set<String>()
        var replacements: [Finding] = []
        for index in result.projects.indices {
            let project = result.projects[index]
            var files = project.envFiles
            var changed: [EnvFile] = []
            for i in files.indices {
                guard files[i].kind == .environment else { continue }
                let rules = Set(files[i].variableNames.flatMap { byName[$0] ?? [] })
                guard let base = files[i].summary(excluding: rules) else { continue }
                let excluded = ignoredPublicKeys.flatMap { base.matches[$0.rawValue] ?? [] }
                // A secret under the same name can be flagged by value alone. Remove only
                // names that the public assignments themselves contributed to the list.
                let flagged = excluded.filter(EnvParser.looksLikeSecretName)
                var remaining = Dictionary(grouping: flagged, by: { $0 }).mapValues(\.count)
                let likely = base.likely.filter { name in
                    guard remaining[name, default: 0] > 0 else { return true }
                    remaining[name, default: 0] -= 1
                    return false
                }
                let count = base.plaintext - excluded.count
                guard files[i].plaintextCount != count || files[i].likelySecretNames != likely else { continue }
                files[i].plaintextCount = count
                files[i].likelySecretNames = likely
                paths.insert(files[i].path)
                changed.append(files[i])
            }
            guard files != project.envFiles else { continue }
            result.projects[index] = Project(path: project.path, name: project.name, frameworks: project.frameworks,
                isGitRepo: project.isGitRepo, envFiles: files, codeScan: project.codeScan)
            replacements += ProjectDiscovery.findings(from: [Project(path: project.path, name: project.name,
                frameworks: project.frameworks, isGitRepo: project.isGitRepo, envFiles: changed)])
        }
        guard !paths.isEmpty else { return }
        func affected(_ f: Finding) -> Bool { f.rule.hasPrefix("secrets.env-") && paths.contains(f.path ?? "") }
        let dates = Dictionary((result.findings + result.ignoredFindings).filter(affected).map { ($0.id, $0.firstSeen) },
                               uniquingKeysWith: min)
        result.findings.removeAll(where: affected)
        result.ignoredFindings.removeAll(where: affected)
        result.findings += replacements.map { f in dates[f.id].map(f.withFirstSeen) ?? f }
    }
}
