import Foundation
import FrangerCore

let depsUsage = "  frangerctl deps [--update] [--registry] PROJECT_ROOT ...   check lockfiles against OSV, offline (--update downloads the data first;\n      --registry asks npm and RubyGems about new and direct dependencies, sending package names only)"

/// frangerctl deps [--update] ROOT ...
/// Checks the projects' lockfiles for known-vulnerable and malicious versions against OSV's downloaded databases.
/// `--update` first downloads the databases for the ecosystems found: only ecosystem names are sent, never packages.
func runDepsCommand(_ args: [String]) -> Int32 {
    let update = args.contains("--update")
    let useRegistry = args.contains("--registry")
    let roots = args.filter { $0 != "--update" && $0 != "--registry" }
    guard !roots.isEmpty, !roots.contains(where: { $0.hasPrefix("-") }) else {
        FileHandle.standardError.write(Data("usage:\n\(depsUsage)\n".utf8))
        return 2
    }
    let projects = ProjectDiscovery.discover(roots: roots).map(\.path)
    let database = OSVDatabase()
    if update {
        let ecosystems = Set(DependencyScan.lockfiles(in: projects).map(\.ecosystem)).sorted()
        if ecosystems.isEmpty { print("No lockfiles found, so there is nothing to download.") }
        else {
            print("Downloading OSV data for \(ecosystems.joined(separator: ", ")) from osv-vulnerabilities.storage.googleapis.com")
            print("(only these ecosystem names are sent; your package lists stay on this Mac)")
        }
        let outcomes = database.update(ecosystems) { eco in print("  \(eco)…") }
        for eco in ecosystems {
            switch outcomes[eco] {
            case .downloaded(let bytes)?: print("  \(eco): downloaded \(ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file))")
            case .current?: print("  \(eco): already current")
            case .failed(let why)?: print("  \(eco): FAILED (\(why))")
            case nil: break
            }
        }
        print("")
    }
    let tool = DependencyScan.locate()
    if useRegistry {
        print("Asking registry.npmjs.org and rubygems.org about new and direct dependencies (package names only)\n")
    }
    let (r, section, _) = DependencyInventory.check(projects: projects, tool: tool, database: database,
                                                 registry: useRegistry ? PackageRegistry() : nil)
    print("Dependencies: \(section.summary)" + (tool.map { " (OSV-Scanner \($0.version))" } ?? ""))
    for e in section.entries {
        print("  [\(e.tag)] \(e.title) — \(e.detail)")
        for f in e.flags { print("      ! \(f)") }
    }
    if !section.findings.isEmpty { print("") }
    for f in section.findings.sorted(by: { ($0.severity, $1.title) > ($1.severity, $0.title) }) {
        print("[\(f.severity.label)] \(f.title)\n    \(f.evidence)\n    → \(f.recommendation)")
    }
    if r.issues.contains(where: \.malicious) { return 3 }
    return r.unchecked.isEmpty ? (r.issues.isEmpty ? 0 : 1) : 4
}
