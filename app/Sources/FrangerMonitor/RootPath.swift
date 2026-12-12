import Foundation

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
    public static func installCommand(from built: String) -> String {
        "sudo /usr/bin/install -o root -g wheel -m 755 \(Coverage.shellQuote(built)) \(path)"
    }
}
