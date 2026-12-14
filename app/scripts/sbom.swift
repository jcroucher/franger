// Software bill of materials for an app bundle, in SPDX 2.3 JSON:
//
//   swift scripts/sbom.swift APP_BUNDLE PACKAGE_RESOLVED GO_MODULES_JSON...
//
// Lists Franger itself, every bundled component from Contents/Resources/components.json (with the SHA-256 of the
// file that ships), the Swift packages pinned in Package.resolved, and the Go modules compiled into each bundled Go
// program (from scripts/go-notices.swift, each verified against the program's own record). Writes
// Contents/Resources/sbom.spdx.json. Licences are given where they were declared by hand; Go modules carry their
// licence texts in Licenses/ and are marked NOASSERTION here rather than guessed.
import Foundation

func fail(_ s: String) -> Never { FileHandle.standardError.write(Data(("sbom: " + s + "\n").utf8)); exit(1) }
let args = CommandLine.arguments
guard args.count >= 3 else { fail("usage: sbom.swift APP_BUNDLE PACKAGE_RESOLVED [GO_MODULES_JSON...]") }
let app = args[1]

struct Component: Decodable { let name, version, source, licence, file, sha256: String }
struct GoModule: Decodable { let path, version, sum: String }
struct Resolved: Decodable {
    struct Pin: Decodable { let identity, location: String; let state: State }
    struct State: Decodable { let revision: String; let version: String? }
    let pins: [Pin]
}

func load<T: Decodable>(_ path: String, as: T.Type) -> T {
    guard let d = FileManager.default.contents(atPath: path) else { fail("can't read \(path)") }
    do { return try JSONDecoder().decode(T.self, from: d) } catch { fail("can't parse \(path): \(error)") }
}

var used = Set<String>()
func spdxID(_ name: String) -> String {
    let base = "SPDXRef-" + name.map { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" ? String($0) : "-" }.joined()
    var id = base, n = 2
    while used.contains(id) { id = base + "-\(n)"; n += 1 }
    used.insert(id)
    return id
}

let info = NSDictionary(contentsOfFile: app + "/Contents/Info.plist")
let appVersion = (info?["CFBundleShortVersionString"] as? String) ?? "0.0.0"
let rootID = spdxID("Franger")
var packages: [[String: Any]] = [[
    "name": "Franger", "SPDXID": rootID, "versionInfo": appVersion, "downloadLocation": "NOASSERTION",
    "filesAnalyzed": false, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "supplier": "Organization: CCFuse",
]]
var relationships: [[String: String]] = [["spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": rootID]]
func contains(_ parent: String, _ child: String) {
    relationships.append(["spdxElementId": parent, "relationshipType": "CONTAINS", "relatedSpdxElement": child])
}

var programIDs: [String: String] = [:]
for c in load(app + "/Contents/Resources/components.json", as: [Component].self) {
    let id = spdxID(c.name)
    programIDs[(c.file as NSString).lastPathComponent] = id
    packages.append(["name": c.name, "SPDXID": id, "versionInfo": c.version, "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
                     "licenseConcluded": "NOASSERTION", "licenseDeclared": c.licence, "comment": c.source + "; ships as " + c.file,
                     "checksums": [["algorithm": "SHA256", "checksumValue": c.sha256]]])
    contains(rootID, id)
}

for p in load(args[2], as: Resolved.self).pins {
    let id = spdxID(p.identity)
    var pkg: [String: Any] = ["name": p.identity, "SPDXID": id, "versionInfo": p.state.version ?? p.state.revision,
                              "downloadLocation": "git+" + p.location + "@" + p.state.revision, "filesAnalyzed": false,
                              "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "comment": "Swift package, compiled into Franger"]
    if p.identity == "swift-secp256k1" { pkg["licenseDeclared"] = "MIT" }
    packages.append(pkg)
    contains(rootID, id)
}

for path in args.dropFirst(3) {
    // GO_MODULES_JSON is named <program>-go-modules.json; its modules belong to that bundled program.
    let program = ((path as NSString).lastPathComponent as NSString).deletingPathExtension.replacingOccurrences(of: "-go-modules", with: "")
    guard let parent = programIDs[program] else { fail("\(path): no bundled program named \(program)") }
    for m in load(path, as: [GoModule].self) {
        let id = spdxID(program + "-" + m.path)
        packages.append(["name": m.path, "SPDXID": id, "versionInfo": m.version, "downloadLocation": "https://proxy.golang.org/\(m.path)/@v/\(m.version).zip",
                         "filesAnalyzed": false, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                         "comment": "Go module in \(program), verified against \(m.sum); licence text in Licenses/\(program)-go-modules.txt",
                         "externalRefs": [["referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                           "referenceLocator": "pkg:golang/\(m.path)@\(m.version)"]]])
        contains(parent, id)
    }
}

let created = ISO8601DateFormatter().string(from: Date())
let doc: [String: Any] = [
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "Franger \(appVersion)",
    "documentNamespace": "https://franger.invalid/spdx/franger-\(appVersion)-\(UUID().uuidString)",
    "creationInfo": ["created": created, "creators": ["Tool: franger scripts/sbom.swift"]],
    "packages": packages, "relationships": relationships,
]
let out = app + "/Contents/Resources/sbom.spdx.json"
let data = try! JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys])
try! data.write(to: URL(fileURLWithPath: out))
print("sbom: \(packages.count) packages → \(out)")
