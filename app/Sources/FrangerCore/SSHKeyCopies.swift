import CryptoKit
import Darwin
import Foundation

/// On-demand local check. Only public fingerprints and file metadata leave the scanner.
public enum SSHKeyCopies {
    public struct Copy: Identifiable, Sendable {
        public var id: String { path }
        public let path: String
        public let protection: SSHInventory.Protection
        public let mode: Int
        public let hardware: Bool
        public var exposed: Bool { !hardware && (protection == .unencrypted || mode & 0o077 != 0) }
    }

    public struct Group: Identifiable, Sendable {
        public var id: String { copies[0].path }
        public let fingerprint: String?
        public let copies: [Copy]
        public var exposed: Bool { copies.contains(where: \.exposed) }
    }

    public struct Report: Sendable {
        public fileprivate(set) var groups: [Group] = []
        public fileprivate(set) var checked = 0
        public fileprivate(set) var inaccessible = 0
        public fileprivate(set) var skipped = 0
        public fileprivate(set) var limited = false
    }

    private struct Identity: Hashable {
        let device: dev_t
        let inode: ino_t
        init(_ st: stat) { device = st.st_dev; inode = st.st_ino }
    }

    private enum Match: Hashable {
        case fingerprint(String)
        case exact(SHA256.Digest)
    }

    public static func scan(roots: [String], key: SSHInventory.Key? = nil,
                            excluding decoys: Set<String>, limit: Int = 500_000,
                            progress: @Sendable (Int) -> Void = { _ in }) -> Report {
        var report = Report()
        var visited = Set<Identity>()
        var groups: [Match: [Copy]] = [:]
        let anchors = Set(key?.privateFiles.map(\.facts.path) ?? [])
        var anchorMatches = Set<Match>()
        let skip: Set<String> = [".git", ".hg", ".svn", ".Trash", ".Trashes", "node_modules", ".build",
                                 "DerivedData", ".venv", ".cache", "Pods", "vendor", "build", "dist"]
        var remaining = limit
        var inspected = 0

        func inspect(_ parent: Int32, _ name: String, _ path: String, _ info: stat) {
            guard !decoys.contains(path), info.st_size >= 64, info.st_size <= 65536,
                  info.st_flags & UInt32(SF_DATALESS) == 0 else { report.skipped += 1; return }
            let fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { report.inaccessible += 1; return }
            defer { close(fd) }
            var file = stat()
            guard fstat(fd, &file) == 0, file.st_mode & S_IFMT == S_IFREG, Identity(file) == Identity(info),
                  file.st_size == info.st_size else { report.inaccessible += 1; return }
            var header = [UInt8](repeating: 0, count: 48)
            guard read(fd, &header, 48) == 48 else { report.inaccessible += 1; return }
            report.checked += 1
            let prefix = String(decoding: header, as: UTF8.self)
            guard prefix.hasPrefix("-----BEGIN "), prefix.contains("PRIVATE KEY-----") else { return }
            var bytes = [UInt8](repeating: 0, count: Int(file.st_size))
            guard pread(fd, &bytes, Int(file.st_size), 0) == file.st_size else { report.inaccessible += 1; return }
            let text = String(decoding: bytes, as: UTF8.self)
            guard let first = text.split(whereSeparator: \.isNewline).first,
                  ["OPENSSH ", "RSA ", "EC ", "DSA ", "ENCRYPTED ", ""].contains(where: { first == "-----BEGIN " + $0 + "PRIVATE KEY-----" }),
                  text.contains(first.replacingOccurrences(of: "BEGIN", with: "END")),
                  let parsed = SSHInventory.parsePrivate(text) else { return }
            let match: Match
            if let blob = parsed.publicBlob {
                match = .fingerprint(SSHInventory.fingerprint(blob))
            } else {
                // PEM and PKCS#8 lack an accessible public component. Never persist a private-key digest.
                match = .exact(SHA256.hash(data: bytes))
            }
            if anchors.contains(path) { anchorMatches.insert(match) }
            groups[match, default: []].append(Copy(path: path, protection: parsed.protection,
                mode: Int(file.st_mode & 0o777), hardware: parsed.type.hasPrefix("sk-")))
        }

        func walk(_ fd: Int32, _ path: String, depth: Int) {
            guard fd >= 0 else { report.inaccessible += 1; return }
            var st = stat()
            guard fstat(fd, &st) == 0, visited.insert(Identity(st)).inserted else { close(fd); return }
            guard let directory = fdopendir(fd) else { close(fd); report.inaccessible += 1; return }
            defer { closedir(directory) }
            while !Task.isCancelled && !report.limited {
                errno = 0
                guard let entry = readdir(directory) else { if errno != 0 { report.inaccessible += 1 }; break }
                let name = withUnsafeBytes(of: entry.pointee.d_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
                if name == "." || name == ".." { continue }
                guard remaining > 0 else { report.limited = true; break }
                remaining -= 1
                inspected += 1
                if inspected.isMultiple(of: 1000) { progress(inspected) }
                let child = path + "/" + name
                guard fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { report.inaccessible += 1; continue }
                switch st.st_mode & S_IFMT {
                case S_IFDIR:
                    guard depth < 24, !skip.contains(name), !name.hasSuffix(".app") else { report.skipped += 1; continue }
                    walk(openat(fd, name, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC), child, depth: depth + 1)
                case S_IFREG:
                    guard visited.insert(Identity(st)).inserted else { continue }
                    inspect(fd, name, child, st)
                default: report.skipped += 1
                }
            }
        }

        for root in roots where !Task.isCancelled && !report.limited {
            let dir = (root as NSString).standardizingPath
            walk(open(dir, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC), dir, depth: 0)
        }
        for (match, copies) in groups {
            let fp: String? = if case let .fingerprint(value) = match { value } else { nil }
            if let key {
                guard anchorMatches.contains(match) || (fp != nil && fp == key.fingerprint) else { continue }
                if copies.count == 1 && anchors.contains(copies[0].path) { continue }
            } else if copies.count < 2 { continue }
            report.groups.append(Group(fingerprint: fp, copies: copies.sorted { $0.path < $1.path }))
        }
        report.groups.sort { $0.exposed != $1.exposed ? $0.exposed : $0.id < $1.id }
        return report
    }
}
