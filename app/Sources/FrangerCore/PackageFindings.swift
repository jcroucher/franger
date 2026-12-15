import Foundation

/// Turns PackageSignals (offline) and PackageRegistry answers (opt-in) into findings, one per lockfile and kind.
public struct PackageChecks: Sendable {
    public var findings: [Finding] = []
    public var flags: [String: [String]] = [:]   // lockfile path → notes for its entry
    public var lookedUp = 0
    public var registryFailed = 0

    static let freshAfter: TimeInterval = 7 * 86400
    static let veryFresh: TimeInterval = 2 * 86400
    static let newPackage: TimeInterval = 30 * 86400
    static let dormant: TimeInterval = 365 * 86400

    public static func run(_ r: DependencyScan.Result, sources: [String: LockfileSources.Report],
                           record: DependencyInventory.Record?, registry: PackageRegistry?, now: Date = Date()) -> PackageChecks {
        var out = PackageChecks()
        // What each lockfile wants looked up, so the registry gets one batch (and one request per name).
        var plans: [(l: DependencyScan.Lockfile, direct: Set<String>, changed: Set<String>, scripts: Set<String>?,
                     lookalikes: [String: String], ask: [DependencyScan.Package])] = []
        for l in r.lockfiles {
            let packages = r.packages[l.path] ?? PackageSignals.lockedPackages(lockfile: l.path) ?? []
            let direct = PackageSignals.directDependencies(lockfile: l.path)
            let changes = record?.changes[l.path]
            var changed: Set<String> = []
            if let c = changes, !c.firstCheck { changed = Set(c.added.map(\.name) + c.updated.map(\.name)) }
            let scripts = PackageSignals.installScripts(lockfile: l.path)
            var lookalikes: [String: String] = [:]
            for name in direct { if let p = PackageSignals.lookalike(name, ecosystem: l.ecosystem) { lookalikes[name] = p } }
            var ask: [DependencyScan.Package] = []
            if registry != nil, PackageRegistry.supportedEcosystems.contains(l.ecosystem) {
                // Fail closed: only names the lockfile shows coming from the public registry are ever sent, and
                // nothing at all when it also uses another registry, so a private package's name never leaves the Mac.
                let privateSource = !(sources[l.path]?.hosts ?? []).subtracting(LockfileSources.defaultRegistries).isEmpty
                if privateSource {
                    out.flags[l.path, default: []].append("Registry checks skipped: packages also come from a non-public source")
                } else if let publicNames = PackageSignals.publicRegistryNames(lockfile: l.path) {
                    // Changed packages first, then lookalikes, then the other direct dependencies.
                    let order = changed.sorted() + lookalikes.keys.sorted() + direct.subtracting(changed).sorted()
                    var seen: Set<String> = []
                    for name in order where publicNames.contains(name) && seen.insert(name).inserted {
                        ask += packages.filter { $0.name == name }
                    }
                    let skipped = Set(order).subtracting(publicNames)
                    if !skipped.isEmpty {
                        out.flags[l.path, default: []].append("Registry checks skipped for \(CredentialInventory.plural(skipped.count, "package")): the lockfile doesn't show them coming from the public registry")
                    }
                } else {
                    out.flags[l.path, default: []].append("Registry checks skipped: this lockfile doesn't record where packages come from")
                }
            }
            if let mismatched = PackageSignals.registrySources(lockfile: l.path)?.mismatched, !mismatched.isEmpty {
                out.findings.append(Finding(rule: "deps.tarball-mismatch", title: "Lockfile entries download a different package in \((l.project as NSString).lastPathComponent)",
                    severity: .high, confidence: .likely, category: .dependencies, asset: HomeDisplay.tilde(l.path),
                    evidence: PackageChecks.list(mismatched) + " (entry → package actually downloaded, \(l.relativePath))",
                    why: "Each lockfile entry names a package and the registry download for it. When the download is a different package, someone edited the lockfile so installing the familiar name fetches other code, which a pull request diff easily hides.",
                    recommendation: "Don't install from this lockfile. Look at its recent changes (`git log -p -- \(SSHInventory.shellQuoted(l.relativePath))`), then regenerate it from package.json.",
                    path: l.path))
            }
            plans.append((l, direct, changed, scripts, lookalikes, ask))
        }
        var answers: [String: PackageRegistry.Info] = [:]
        if let registry {
            let wanted = plans.flatMap { p in p.ask.map { (ecosystem: p.l.ecosystem, package: $0) } }
            answers = registry.lookup(wanted, now: now)
            out.lookedUp = answers.count
            out.registryFailed = Set(wanted.map { $0.ecosystem + "|" + $0.package.key }).subtracting(answers.keys).count
        }
        for p in plans {
            out.findings += findings(p.l, changed: p.changed, scripts: p.scripts, lookalikes: p.lookalikes,
                                     registry: Dictionary(uniqueKeysWithValues: p.ask.compactMap { pk in
                                         answers[p.l.ecosystem + "|" + pk.key].map { (pk, $0) } }),
                                     now: now)
            if !p.ask.isEmpty {
                let got = p.ask.filter { answers[p.l.ecosystem + "|" + $0.key] != nil }.count
                out.flags[p.l.path, default: []].append("Registry: \(got) of \(CredentialInventory.plural(p.ask.count, "package")) checked")
            }
        }
        return out
    }

    static func list(_ items: [String], limit: Int = 5) -> String {
        let shown = items.prefix(limit).map { DependencyScan.display($0, limit: 80) }
        return shown.joined(separator: ", ") + (items.count > limit ? " and \(items.count - limit) more" : "")
    }

    static func ago(_ d: Date, _ now: Date) -> String {
        let h = Int(max(0, now.timeIntervalSince(d)) / 3600)
        return h < 48 ? CredentialInventory.plural(max(h, 1), "hour") + " ago" : "\(h / 24) days ago"
    }

    static func findings(_ l: DependencyScan.Lockfile, changed: Set<String>, scripts: Set<String>?, lookalikes: [String: String],
                         registry: [DependencyScan.Package: PackageRegistry.Info], now: Date) -> [Finding] {
        let project = (l.project as NSString).lastPathComponent
        let asset = HomeDisplay.tilde(l.path)
        let manager = l.ecosystem == "RubyGems" ? "RubyGems" : "npm"
        var out: [Finding] = []
        func add(_ rule: String, _ title: String, _ sev: Severity, _ conf: Confidence, _ evidence: String, _ why: String, _ rec: String,
                 limitations: String? = nil) {
            out.append(Finding(rule: rule, title: title + " in \(project)", severity: sev, confidence: conf, category: .dependencies,
                               asset: asset, evidence: evidence + " (\(l.relativePath))", why: why, recommendation: rec,
                               limitations: limitations, path: l.path))
        }
        let byName = Dictionary(grouping: registry, by: { $0.key.name })
        func info(_ name: String) -> [PackageRegistry.Info] { (byName[name] ?? []).map(\.value) }

        // Lookalike names, stronger when the registry says the package is new or gone.
        if !lookalikes.isEmpty {
            let young = lookalikes.keys.filter { n in info(n).contains { i in i.created.map { now.timeIntervalSince($0) < Self.newPackage } ?? false } }
            add("deps.lookalike", "A dependency's name looks like a popular package's", young.isEmpty ? .medium : .high,
                young.isEmpty ? .possible : .likely,
                list(lookalikes.sorted { $0.key < $1.key }.map { "\($0.key) (like \($0.value))" })
                    + (young.isEmpty ? "" : "; first published in the last 30 days: " + list(young.sorted())),
                "Typosquats are published under names one slip away from popular packages, so a typo, or an AI assistant inventing a plausible name, installs them instead. Many run code at install time.",
                "Check the name is the package you meant: open its \(manager) page and compare the author, downloads and repository. If it's a typo, fix the manifest, delete the package folder and reinstall, then check for unexpected access to your credentials.",
                limitations: "Compares direct dependencies against a built-in list of popular names, so some lookalikes are legitimate forks or plugins.")
        }

        // New packages that run install scripts.
        if let scripts, !changed.isEmpty {
            let risky = changed.intersection(scripts).sorted()
            if !risky.isEmpty {
                add("deps.install-script-new", "New dependencies run install scripts", .medium, .confirmed,
                    list(risky) + " added or updated since the last check, and the lockfile says each runs a script when it installs",
                    "An install script runs on your Mac with access to your keys and tokens the moment the package installs. Most npm credential stealers start this way.",
                    "Look at each package's install script before installing. Install with `frangerctl install -- npm install` (sandboxed, no access to credentials), or set `ignore-scripts=true` and allow scripts only for packages that need them.")
            }
        }

        guard !registry.isEmpty else { return out }
        let gone = registry.filter { !$0.value.takenDown && (!$0.value.exists || !$0.value.versionExists) }.map(\.key)
        if !gone.isEmpty {
            add("deps.not-on-registry", "Locked packages aren't on \(manager)", .high, .likely,
                list(gone.sorted().map { $0.name + " " + $0.version }) + " couldn't be found on the public registry",
                "A version that isn't on the registry was removed after it was published, which is what happens to malware, or the name was never public: an invented name someone can still register.",
                "Find out where the version came from before installing again. Remove it if nothing needs it, and check for unexpected access to your credentials if it was installed.")
        }
        let down = registry.filter(\.value.takenDown).map(\.key.name)
        if !down.isEmpty {
            add("deps.taken-down", "\(manager) took down a package this project uses", .critical, .likely,
                list(Array(Set(down)).sorted()) + ": the registry has replaced or unpublished it",
                "npm replaces packages found to be malicious with a security placeholder, so every copy installed before then is the malicious one.",
                "Don't install. Remove the package, then treat the Mac as exposed if it was installed: check Franger's Live Monitor and rotate the credentials it could reach.")
        }
        let dropped = registry.filter { $0.value.previousAttested == true && $0.value.attested == false }.map(\.key)
        if !dropped.isEmpty {
            add("deps.provenance-dropped", "A package release lost its provenance", .high, .likely,
                list(dropped.sorted().map { $0.name + " " + $0.version }) + ": the previous release was built and signed by CI (provenance), this one wasn't",
                "Maintainers who publish from CI with provenance rarely stop. A release without it is what a stolen npm token produces when the attacker publishes from their own machine.",
                "Pin the previous version until the maintainers confirm the release, and compare its contents with the repository.")
        }
        // A first release by someone new is usually a new maintainer. It's the takeover pattern (event-stream) when the
        // package had been dormant for a year, or the release runs an install script.
        let newPublisher = registry.compactMap { i -> String? in
            guard let p = i.value.publisher, i.value.previousPublisher != nil, !i.value.previousMaintainers.contains(p) else { return nil }
            var why: [String] = []
            if let prev = i.value.previousPublished, let mine = i.value.published, mine.timeIntervalSince(prev) > Self.dormant {
                why.append("the first release in \(Int(mine.timeIntervalSince(prev) / (365 * 86400))) year(s)")
            }
            if scripts?.contains(i.key.name) == true { why.append("it runs an install script") }
            guard !why.isEmpty else { return nil }
            return "\(i.key.name) \(i.key.version) by \(DependencyScan.display(p, limit: 40)) (" + why.joined(separator: ", ") + ")"
        }
        if !newPublisher.isEmpty {
            add("deps.new-publisher", "A package release came from a new account", .medium, .possible,
                list(newPublisher.sorted()) + ": the publisher hadn't published or maintained any earlier release",
                "Takeovers of abandoned packages look like this: a long-quiet package gets a release from someone new, sometimes with an install script added.",
                "Check the package's repository and changelog for the handover before relying on this version, and read the install script if there is one.",
                limitations: "Only reported with a year-long gap or an install script, because new maintainers are common.")
        }
        let fresh = registry.filter { i in i.value.published.map { now.timeIntervalSince($0) < Self.freshAfter } ?? false }
        if !fresh.isEmpty {
            let veryFresh = fresh.contains { now.timeIntervalSince($0.value.published!) < Self.veryFresh }
            add("deps.fresh-release", "Package versions released in the last week", veryFresh ? .medium : .low, .confirmed,
                list(fresh.sorted { $0.value.published! > $1.value.published! }.map { "\($0.key.name) \($0.key.version) (\(ago($0.value.published!, now)))" }),
                "Malicious releases are usually found and removed within days. Waiting a week before installing a new version avoids most of them.",
                "Prefer the previous version until it's a week old. npm (`min-release-age`), pnpm (`minimumReleaseAge`) and Yarn (`npmMinimalAgeGate`) can enforce this.")
        }
        let young = registry.filter { i in !lookalikes.keys.contains(i.key.name) && (i.value.created.map { now.timeIntervalSince($0) < Self.newPackage } ?? false) }
        if !young.isEmpty {
            add("deps.new-package", "Recently created packages", .medium, .confirmed,
                list(Array(Set(young.map(\.key.name))).sorted()) + ": first published in the last 30 days",
                "A package with almost no history has had little scrutiny, and names invented by AI assistants are registered by attackers once they notice.",
                "Check who publishes it and that it's the package you meant before installing.")
        }
        return out
    }
}
