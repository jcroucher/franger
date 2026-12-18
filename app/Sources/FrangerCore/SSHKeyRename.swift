import Darwin
import Foundation

extension SSHInventory {
    public struct RenameError: LocalizedError {
        public let errorDescription: String?
        init(_ text: String) { errorDescription = text }
    }

    public struct KeyRename: Sendable {
        public struct Move: Sendable {
            let file: KeyFile
            public let from: String
            public let to: String
        }
        public let moves: [Move]
        let source: String
        let target: String
        public let directory: String
        let home: String

        public init(key: Key, name: String, home: String = CredentialInventory.defaultHome) throws {
            guard name.wholeMatch(of: #/[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,179}/#) != nil,
                  !name.lowercased().hasSuffix(".pub"), !skippedNames.contains(name.lowercased()) else {
                throw RenameError("Use a base name without .pub, using letters, numbers, underscores, dots or hyphens. SSH configuration names are reserved.")
            }
            guard let first = key.files.first else { throw RenameError("No local files to rename.") }
            let dir = (first.facts.path as NSString).deletingLastPathComponent
            guard dir.hasPrefix(home + "/"), !dir.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else {
                throw RenameError("Choose a key folder inside your home directory or change the display name only.")
            }
            var bases = Set<String>()
            var planned: [Move] = []
            for file in key.files {
                let suffix: String = switch file.role {
                case .privateKey: ""
                case .publicKey: ".pub"
                case .certificate: "-cert.pub"
                }
                let path = file.facts.path
                let from = (path as NSString).lastPathComponent
                guard path == dir + "/" + from, from.hasSuffix(suffix) else {
                    throw RenameError("The files are in different folders or have different naming conventions. Change the display name only.")
                }
                guard file.facts.ownerIsMe, !file.facts.isSymlink, file.facts.links == 1 else {
                    throw RenameError("\(file.facts.displayPath) is linked or owned by another user. Change the display name only.")
                }
                guard file.facts.fileIdentity != nil else {
                    throw RenameError("Check SSH keys again to refresh file information before renaming.")
                }
                bases.insert(String(from.dropLast(suffix.count)))
                planned.append(Move(file: file, from: from, to: name + suffix))
            }
            guard bases.count == 1, let source = bases.first, !key.publicFileMismatch else {
                throw RenameError("These files don’t form one matching key set. Change the display name only.")
            }
            guard !bases.contains(name) else { throw RenameError("Choose a different file name.") }
            self.source = source
            self.home = home
            target = name
            directory = dir
            moves = planned
        }

        public func perform() throws {
            // Pin each directory before descending so a symlink anywhere below home cannot redirect the rename.
            let flags = O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC
            var fd = open(home, flags)
            guard fd >= 0 else { throw RenameError("Couldn’t open your home folder safely.") }
            for component in directory.dropFirst(home.count).split(separator: "/") {
                let next = openat(fd, String(component), flags)
                close(fd)
                guard next >= 0 else { throw RenameError("Couldn’t open \(directory) safely. Check for links and permissions.") }
                fd = next
            }
            defer { close(fd) }
            var st = stat()
            guard fstat(fd, &st) == 0, st.st_uid == getuid(), st.st_mode & 0o022 == 0 else {
                throw RenameError("The key folder must be owned by you and not writable by other users.")
            }
            // Even a public-only rename must not attach that file to an unrelated private key.
            for suffix in ["", ".pub", "-cert.pub"] {
                if !moves.contains(where: { $0.from == source + suffix }) {
                    guard fstatat(fd, source + suffix, &st, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
                        throw RenameError("A companion file could not be matched. Check the key set again before renaming.")
                    }
                }
                guard fstatat(fd, target + suffix, &st, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
                    throw RenameError("A file already exists at \(directory)/\(target + suffix) or its status couldn’t be checked.")
                }
            }
            var completed: [Move] = []
            for move in moves {
                guard SSHInventory.facts(move.file.facts.path, home: home) == move.file.facts,
                      fstatat(fd, move.from, &st, AT_SYMLINK_NOFOLLOW) == 0, st.st_mode & S_IFMT == S_IFREG,
                      renameatx_np(fd, move.from, fd, move.to, UInt32(RENAME_EXCL)) == 0 else {
                    let rollback = completed.reversed().filter {
                        renameatx_np(fd, $0.to, fd, $0.from, UInt32(RENAME_EXCL)) != 0
                    }
                    if !rollback.isEmpty {
                        throw RenameError("Some files couldn’t be restored. Check \(directory) for " + rollback.map(\.to).joined(separator: ", "))
                    }
                    throw RenameError("Couldn’t rename \(move.from). Check permissions and rescan in case the files changed.")
                }
                completed.append(move)
            }
        }
    }
}
