import Foundation
import Security

/// Where Franger's native client is installed for running as root (developer mode, and full mode before the system
/// extension), and the check that makes `sudo` on it safe.
///
/// `sudo` on a file the user can write (such as inside Franger.app in the user's folder) would let any program
/// running as the user replace it and get root. So the client is copied once into a root-owned folder, and Franger
/// only ever suggests running that copy, after checking the file and every folder above it.
public enum NativeClientInstall {
    public static let path = "/Library/PrivilegedHelperTools/dev.franger.franger-es"

    /// True when `path` and every directory above it are owned by root, not writable by group or others, and not
    /// symlinks. Only then can no unprivileged program have replaced what `sudo` will run.
    public static func isRootOnly(_ path: String) -> Bool {
        guard path.hasPrefix("/") else { return false }
        var p = path
        while true {
            var st = stat()
            guard lstat(p, &st) == 0 else { return false }
            if (st.st_mode & S_IFMT) == S_IFLNK { return false }
            if st.st_uid != 0 { return false }
            if st.st_mode & (S_IWGRP | S_IWOTH) != 0 { return false }
            if p == "/" { return true }
            p = (p as NSString).deletingLastPathComponent
            if p.isEmpty { p = "/" }
        }
    }

    /// The installed client, if it is safe to run as root.
    public static var installed: String? { isRootOnly(path) ? path : nil }

    /// Copies a client you built into the root-owned location. Run it only with a build you made yourself: this is
    /// the one moment a user-writable file is trusted.
    ///
    /// The copy is made into a root-owned staging file first and checked THERE against the code hash Franger saw when
    /// it showed this command; only then is it moved into place. A file swapped in after that point is refused.
    /// (One swapped in before Franger looked would be pinned instead: build it yourself, then install straight away.
    /// The signed release installs a system extension through macOS and doesn't use this.)
    public static func installCommand(from built: String) -> String {
        guard let script = installScript(from: built) else {
            return "sudo /usr/bin/install -o root -g wheel -m 755 \(Coverage.shellQuote(built)) \(path)"
        }
        return "sudo /bin/sh -c " + Coverage.shellQuote(script)
    }

    /// The script run as root by `installCommand` (nil if the file isn't signed at all).
    public static func installScript(from built: String) -> String? {
        guard let cdhash = codeHash(built) else { return nil }
        let dir = (path as NSString).deletingLastPathComponent
        let script = "set -e; t=$(/usr/bin/mktemp \(dir)/.franger-es.XXXXXX); "
            + "/usr/bin/install -o root -g wheel -m 755 \(Coverage.shellQuote(built)) \"$t\"; "
            + "/usr/bin/codesign -v -R=\"cdhash H\\\"\(cdhash)\\\"\" \"$t\" || { /bin/rm -f \"$t\"; echo 'franger-es changed since Franger checked it; not installed.' >&2; exit 1; }; "
            + "/bin/mv -f \"$t\" \(path)"
        return script
    }

    /// The code-signing requirement the staged copy must meet.
    public static func pinnedRequirement(_ cdhash: String) -> String { "cdhash H\"\(cdhash)\"" }

    /// The code directory hash of a signed binary (ad hoc included), as hex.
    public static func codeHash(_ path: String) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let d = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return nil }
        return d.map { String(format: "%02x", $0) }.joined()
    }
}
