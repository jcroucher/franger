// Licence notices for the Go modules compiled into a bundled Go program (Gitleaks, OSV-Scanner):
//
//   swift scripts/go-notices.swift BINARY CACHE_DIR NOTICES_OUT MODULES_JSON_OUT
//
// 1. Reads the module list Go embeds in every binary (build info: module path, version and h1: checksum).
// 2. Downloads each module's zip from proxy.golang.org at build time (cached in CACHE_DIR), and checks it against
//    the h1: checksum from the binary: the same check `go` itself makes, so a tampered download is refused.
// 3. Writes every LICENSE / COPYING / NOTICE file found at the top of each module into NOTICES_OUT, and the module
//    list (for the SBOM) into MODULES_JSON_OUT.
// Fails if a module can't be verified or has no licence file, so a release can't ship with gaps.
import CryptoKit
import Foundation

struct Module: Codable {
    let path: String
    let version: String
    let sum: String
    var licenseFiles: [String] = []
}

func fail(_ s: String) -> Never { FileHandle.standardError.write(Data(("go-notices: " + s + "\n").utf8)); exit(1) }

let args = CommandLine.arguments
guard args.count == 5 else { fail("usage: go-notices.swift BINARY CACHE_DIR NOTICES_OUT MODULES_JSON_OUT") }
let (binary, cache, noticesOut, modulesOut) = (args[1], args[2], args[3], args[4])

// MARK: Build info

/// Go 1.18+ build info: "\xff Go buildinf:" + ptrsize + flags in a 32-byte header, then (flags & 2) two varint-length strings: the Go
/// version and the module info, which is wrapped in 16-byte sentinels.
func buildInfo(_ data: Data) -> (goVersion: String, modinfo: String)? {
    let magic = Data([0xff] + Array(" Go buildinf:".utf8))
    guard let r = data.range(of: magic) else { return nil }
    guard data[r.upperBound + 1] & 2 != 0 else { return nil }  // only the inline-string layout (Go 1.18+)
    var i = r.lowerBound + 32                                    // the header is padded to 32 bytes
    func varint() -> Int {
        var v = 0, shift = 0
        while true {
            let b = Int(data[i]); i += 1
            v |= (b & 0x7f) << shift
            if b < 0x80 { return v }
            shift += 7
        }
    }
    func string() -> String {
        let n = varint()
        defer { i += n }
        return String(decoding: data[i..<i + n], as: UTF8.self)
    }
    let version = string()
    var mod = string()
    if mod.count >= 33 { mod = String(mod.dropFirst(16).dropLast(16)) }
    return (version, mod)
}

guard let bin = FileManager.default.contents(atPath: binary), let info = buildInfo(bin) else { fail("no Go build info in \(binary)") }
var modules: [Module] = []
var main = ""
for line in info.modinfo.split(separator: "\n") {
    let f = line.split(separator: "\t").map(String.init)
    switch f.first {
    case "mod": main = f.count > 2 ? "\(f[1]) \(f[2])" : f[1]
    case "dep" where f.count >= 4: modules.append(Module(path: f[1], version: f[2], sum: f[3]))
    case "=>" where f.count >= 4: modules[modules.count - 1] = Module(path: f[1], version: f[2], sum: f[3])
    default: break
    }
}
guard !modules.isEmpty else { fail("no dependencies listed in \(binary)") }

// MARK: Download and verify

/// Module proxy escaping: capital letters become "!" + lower case.
func escape(_ s: String) -> String { s.map { $0.isUppercase ? "!" + $0.lowercased() : String($0) }.joined() }

func run(_ exe: String, _ a: [String]) -> (Int32, Data) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = a
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    try! p.run()
    let d = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, d)
}

/// golang.org/x/mod/sumdb/dirhash Hash1: SHA-256 over "<sha256 hex>  <name>\n" for every file, names sorted.
/// The zip is unpacked once into a scratch folder inside the cache, hashed, and the folder removed.
func h1(zip: String) -> String? {
    let (s, list) = run("/usr/bin/unzip", ["-Z1", zip])
    guard s == 0 else { return nil }
    let names = String(decoding: list, as: UTF8.self).split(separator: "\n").map(String.init).filter { !$0.hasSuffix("/") }.sorted()
    guard names.allSatisfy({ !$0.hasPrefix("/") && !$0.split(separator: "/").contains("..") }) else { return nil }
    // Module zips never contain links: refuse any (before unpacking an archive that isn't verified yet).
    let (_, long) = run("/usr/bin/unzip", ["-Z", zip])
    guard !String(decoding: long, as: UTF8.self).split(separator: "\n").contains(where: { $0.hasPrefix("l") }) else { return nil }
    let dir = cache + "/.unpack-" + UUID().uuidString
    defer { try? FileManager.default.removeItem(atPath: dir) }
    guard run("/usr/bin/unzip", ["-qq", "-o", zip, "-d", dir]).0 == 0 else { return nil }
    var summary = ""
    for n in names {
        guard let content = FileManager.default.contents(atPath: dir + "/" + n) else { return nil }
        summary += SHA256.hash(data: content).map { String(format: "%02x", $0) }.joined() + "  " + n + "\n"
    }
    return "h1:" + Data(SHA256.hash(data: Data(summary.utf8))).base64EncodedString()
}

try? FileManager.default.createDirectory(atPath: cache, withIntermediateDirectories: true)
var notices = "Go modules compiled into \((binary as NSString).lastPathComponent) (\(main), built with \(info.goVersion)).\n"
notices += "Each module below was checked against the h1: checksum recorded in the binary.\n"
// Top-level files whose names start with these (LICENSE, LICENSE.code, LICENSE-APACHE, COPYING.md, …).
let licenceNames = ["LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "PATENTS"]
for i in modules.indices {
    let m = modules[i]
    let zip = cache + "/" + escape(m.path).replacingOccurrences(of: "/", with: "_") + "@" + escape(m.version) + ".zip"
    if !FileManager.default.fileExists(atPath: zip) {
        let url = "https://proxy.golang.org/\(escape(m.path))/@v/\(escape(m.version)).zip"
        let (s, _) = run("/usr/bin/curl", ["-fsSL", "--proto", "=https", "--max-time", "120", "-o", zip + ".part", url])
        guard s == 0 else { fail("couldn't download \(m.path) \(m.version)") }
        guard rename(zip + ".part", zip) == 0 else { fail("couldn't store \(m.path)") }
    }
    guard let got = h1(zip: zip), got == m.sum else {
        unlink(zip)
        fail("\(m.path) \(m.version): checksum doesn't match the binary's record; refusing it")
    }
    let prefix = "\(m.path)@\(m.version)/"
    let (_, list) = run("/usr/bin/unzip", ["-Z1", zip])
    let top = String(decoding: list, as: UTF8.self).split(separator: "\n").map(String.init)
        .filter { name in
            guard name.hasPrefix(prefix) else { return false }
            let file = String(name.dropFirst(prefix.count))
            return !file.contains("/") && licenceNames.contains { file.uppercased().hasPrefix($0) }
        }.sorted()
    guard !top.isEmpty else { fail("\(m.path) \(m.version) has no licence file at its top level") }
    notices += "\n" + String(repeating: "=", count: 78) + "\n\(m.path) \(m.version)\n" + String(repeating: "=", count: 78) + "\n"
    for f in top {
        let (_, text) = run("/usr/bin/unzip", ["-p", zip, f])
        notices += "\n--- \(f.dropFirst(prefix.count)) ---\n\n" + String(decoding: text, as: UTF8.self)
        modules[i].licenseFiles.append(String(f.dropFirst(prefix.count)))
    }
}
try! notices.write(toFile: noticesOut, atomically: true, encoding: .utf8)
let enc = JSONEncoder()
enc.outputFormatting = [.prettyPrinted, .sortedKeys]
try! enc.encode(modules).write(to: URL(fileURLWithPath: modulesOut))
print("go-notices: \(modules.count) modules verified for \((binary as NSString).lastPathComponent)")
