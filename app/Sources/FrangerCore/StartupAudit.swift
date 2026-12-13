import Foundation

/// Persistence beyond launchd (PLAN §5.4): shell startup files, cron, SSH authorized_keys, sudoers.d,
/// configuration profiles and MDM enrollment, and login/background items. Read-only, no root.
public enum StartupAudit {
    static let maxShellBytes = 4 << 20
    static let maxLineBytes = 16 << 10

    public static let shellFiles = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bash_profile", ".bashrc",
                                    ".bash_login", ".profile", ".config/fish/config.fish"]

    struct LinePattern: @unchecked Sendable {
        let reason: String
        let regex: NSRegularExpression
    }

    /// Things malware adds to startup files and crontabs. Heuristics: a match is a reason to look, not proof.
    static let patterns: [LinePattern] = [
        ("downloads and runs code", #"(curl|wget)\b[^|;#]*\|\s*(sudo\s+)?(ba|z|fi)?sh\b"#),
        ("evaluates downloaded code", #"(eval|source|\.)\s+["']?\s*<?\(?\$\(\s*(curl|wget)\b"#),
        ("decodes and runs hidden code", #"(base64\s+(-d|-D|--decode)[^|]*\|\s*(ba|z)?sh)|(b64decode|fromCharCode|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2})"#),
        ("runs AppleScript", #"\bosascript\b"#),
        ("starts a background process", #"\bnohup\b|\bdisown\b|\bsetsid\b"#),
        ("injects a library", #"\bDYLD_(INSERT_LIBRARIES|LIBRARY_PATH)\b"#),
        ("redefines sudo", #"(\balias\s+sudo=|\bsudo\s*\(\)\s*\{|\bfunction\s+sudo\b)"#),
        ("runs from a temporary or shared folder", #"(^|[\s'"=:])(/tmp/|/private/tmp/|/var/tmp/|/Users/Shared/)\S+"#),
    ].map { LinePattern(reason: $0.0, regex: try! NSRegularExpression(pattern: $0.1, options: [.caseInsensitive])) }

    /// Reasons a line stands out, with comments ignored.
    public static func flags(forLine raw: String) -> [String] {
        var line = raw.trimmingCharacters(in: .whitespaces)
        guard !line.isEmpty, !line.hasPrefix("#") else { return [] }
        // Patterns run on at most the first 16 KB: regexes can backtrack badly on huge lines, and a startup file
        // with a line that long is unusual in itself.
        var extra: [String] = []
        if line.utf8.count > maxLineBytes {
            line = String(decoding: line.utf8.prefix(maxLineBytes), as: UTF8.self)
            extra = ["unusually long line (only the start was checked)"]
        }
        let range = NSRange(line.startIndex..., in: line)
        return patterns.filter { $0.regex.firstMatch(in: line, range: range) != nil }.map(\.reason) + extra
    }

    /// Flagged lines in a script: (line number, reasons). Never returns the line text, which may hold secrets.
    static func flaggedLines(_ text: String) -> [(Int, [String])] {
        text.split(separator: "\n", omittingEmptySubsequences: false).enumerated().compactMap { i, line in
            let f = flags(forLine: String(line))
            return f.isEmpty ? nil : (i + 1, f)
        }
    }

    public static func run(home: String = CredentialInventory.defaultHome, remoteLoginOn: Bool? = nil) -> AuditSection {
        var entries: [AuditEntry] = [], findings: [Finding] = []
        var uncheckedRules: Set<String> = [], uncheckedPrefixes: [String] = []
        let limits = "Pattern checks only: a clean file can still do something harmful, and a flagged line may be legitimate."

        // Shell startup files: run in every new terminal, so a favourite place to persist.
        for rel in shellFiles {
            let path = home + "/" + rel
            guard CredentialInventory.lstatInfo(path) != nil else { continue } // absent
            // Read through symlinks (dotfile managers link these) and scan at most the first 4 MB. Being unreadable is
            // itself recorded as the entry's state, so History reports the change; only this file's finding is unproven.
            let read = CredentialInventory.readFollowingLinks(path, limit: maxShellBytes)
            guard let data = read.data else {
                uncheckedRules.insert("startup.shell-file|" + path)
                entries.append(AuditEntry(id: path, title: "~/" + rel, detail: "Couldn't be read: \(read.problem ?? "unknown reason").",
                                          tag: "Shell startup", flags: ["not checked: " + (read.problem ?? "unreadable")]))
                continue
            }
            let lines = flaggedLines(String(decoding: data, as: UTF8.self))
            var reasons = Array(Set(lines.flatMap(\.1))).sorted()
            if read.truncated {
                reasons.append("larger than \(maxShellBytes >> 20) MB, only the start was checked")
                findings.append(Finding(rule: "startup.shell-file-size", title: "Unusually large shell startup file", severity: .medium,
                                        confidence: .possible, category: .persistence, asset: "~/" + rel,
                                        evidence: "Larger than \(maxShellBytes >> 20) MB; only the first \(maxShellBytes >> 20) MB were checked.",
                                        why: "Startup files are normally a few kilobytes. A huge one can hide commands past the part that gets checked.",
                                        recommendation: "Open the file and find out what made it so large.", path: path))
            }
            let where_ = lines.prefix(6).map { String($0.0) }.joined(separator: ", ")
            entries.append(AuditEntry(id: path, title: "~/" + rel,
                                      detail: lines.isEmpty && !read.truncated ? "Runs whenever a shell starts. Nothing unusual found."
                                          : "Runs whenever a shell starts. Flagged: line\(lines.count == 1 ? "" : "s") \(where_)\(lines.count > 6 ? ", …" : "").",
                                      tag: "Shell startup", flags: reasons))
            if !lines.isEmpty {
                findings.append(Finding(rule: "startup.shell-file", title: "Unusual commands in a shell startup file",
                                        severity: reasons.contains(where: { $0.contains("downloads") || $0.contains("hidden") || $0.contains("evaluates") }) ? .high : .medium,
                                        confidence: .possible, category: .persistence, asset: "~/" + rel,
                                        evidence: "Line\(lines.count == 1 ? "" : "s") \(where_): " + reasons.joined(separator: "; "),
                                        why: "Commands in this file run every time you open a terminal. Stealers and backdoors add lines here to start again after a reboot.",
                                        recommendation: "Open the file and check the flagged lines. Remove anything you didn't add yourself.",
                                        limitations: limits, path: path))
            }
        }

        // The user's crontab.
        let cron = Subprocess.run("/usr/bin/crontab", ["-l"], timeout: 5)
        var cronChecked = true
        if cron.status == 0 {
            let assignment = try! NSRegularExpression(pattern: #"^[A-Za-z_][A-Za-z0-9_]*\s*="#)
            let jobs = cron.stdout.split(separator: "\n").map(String.init).filter {
                let t = $0.trimmingCharacters(in: .whitespaces)
                return !t.isEmpty && !t.hasPrefix("#") && assignment.firstMatch(in: t, range: NSRange(t.startIndex..., in: t)) == nil
            }
            for (i, job) in jobs.enumerated() {
                let f = flags(forLine: job)
                entries.append(AuditEntry(id: "cron.\(i)", title: "Cron job \(i + 1)", detail: "Scheduled in your crontab (`crontab -l` to see it).",
                                          tag: "Cron", flags: f))
            }
            if !jobs.isEmpty {
                let flagged = jobs.map(flags(forLine:)).filter { !$0.isEmpty }
                findings.append(Finding(rule: "startup.cron", title: flagged.isEmpty ? "Cron jobs in your crontab" : "Unusual cron job",
                                        severity: flagged.isEmpty ? .low : .high, confidence: .possible, category: .persistence,
                                        asset: "crontab (\(NSUserName()))",
                                        evidence: "\(jobs.count) job\(jobs.count == 1 ? "" : "s")" + (flagged.isEmpty ? "" : "; " + Array(Set(flagged.flatMap { $0 })).sorted().joined(separator: "; ")),
                                        why: "Cron is rarely used on modern macOS, which makes it a quiet place for malware to persist.",
                                        recommendation: "Run `crontab -l` and check each job. Remove any you don't recognise with `crontab -e`.",
                                        limitations: limits))
            }
        } else if !cron.stderr.contains("no crontab") {
            cronChecked = false
            uncheckedRules.insert("startup.cron")
            uncheckedPrefixes.append("cron.")
        }

        // SSH authorized_keys: anyone holding one of these keys can log in when Remote Login is on.
        let authorized = home + "/.ssh/authorized_keys"
        // The finding needs both the keys and Remote Login's state; without either, its absence proves nothing.
        if remoteLoginOn == nil { uncheckedRules.insert("startup.authorized-keys") }
        if CredentialInventory.lstatInfo(authorized) != nil, FileManager.default.contents(atPath: authorized) == nil {
            uncheckedRules.insert("startup.authorized-keys")
            uncheckedPrefixes.append("authkey.")
        }
        if let data = FileManager.default.contents(atPath: authorized) {
            let keys = String(decoding: data, as: UTF8.self).split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
            for (i, key) in keys.enumerated() {
                let parts = key.split(separator: " ").map(String.init)
                let typeIndex = parts.firstIndex { $0.hasPrefix("ssh-") || $0.hasPrefix("ecdsa-") || $0.hasPrefix("sk-") } ?? 0
                let comment = parts.count > typeIndex + 2 ? parts[(typeIndex + 2)...].joined(separator: " ") : "no comment"
                var f: [String] = []
                if typeIndex > 0 && parts[0].contains("command=") { f.append("runs a forced command") }
                entries.append(AuditEntry(id: "authkey.\(i)", title: comment,
                                          detail: (parts.indices.contains(typeIndex) ? parts[typeIndex] : "key") + " in ~/.ssh/authorized_keys",
                                          tag: "SSH login key", flags: f))
            }
            if !keys.isEmpty, remoteLoginOn == true {
                findings.append(Finding(rule: "startup.authorized-keys", title: "SSH keys can log in to this Mac",
                                        severity: .medium, confidence: .confirmed, category: .persistence, asset: "~/.ssh/authorized_keys",
                                        evidence: "\(keys.count) key\(keys.count == 1 ? "" : "s"), and Remote Login is on",
                                        why: "Attackers add their own key here to keep access. Each key can log in as you without a password.",
                                        recommendation: "Check every key's comment and remove those you don't recognise, or turn off Remote Login.",
                                        path: authorized))
            }
        }

        // sudoers.d: names only; the files are readable by root alone.
        if let names = try? FileManager.default.contentsOfDirectory(atPath: "/etc/sudoers.d") {
            for name in names.sorted() {
                entries.append(AuditEntry(id: "sudoers." + name, title: "/etc/sudoers.d/" + name,
                                          detail: "Extra sudo rules. Franger can't read their contents without admin rights.", tag: "sudo rules"))
            }
        }

        // Configuration profiles and MDM: profiles can add root certificates, proxies and VPNs.
        let enrollment = Subprocess.run("/usr/bin/profiles", ["status", "-type", "enrollment"], timeout: 5)
        let mdm = enrollment.stdout.contains("MDM enrollment: Yes")
        if enrollment.status != 0 { uncheckedRules.insert("startup.profile"); uncheckedPrefixes.append("mdm") }
        if enrollment.status == 0 {
            entries.append(AuditEntry(id: "mdm", title: mdm ? "Managed by MDM" : "Not managed by MDM",
                                      detail: enrollment.stdout.split(separator: "\n").joined(separator: " · "), tag: "Management"))
        }
        let profiles = Subprocess.run("/usr/bin/profiles", ["list"], timeout: 5)
        if profiles.status != 0 || profiles.timedOut { uncheckedRules.insert("startup.profile"); uncheckedPrefixes.append("profile.") }
        let profileLines = profiles.stdout.split(separator: "\n").filter { $0.contains("profileIdentifier:") }
        for line in profileLines {
            let id = line.components(separatedBy: "profileIdentifier:").last?.trimmingCharacters(in: .whitespaces) ?? "profile"
            entries.append(AuditEntry(id: "profile." + id, title: id, detail: "Configuration profile installed for you.", tag: "Profile"))
        }
        if !profileLines.isEmpty && !mdm {
            findings.append(Finding(rule: "startup.profile", title: "Configuration profile installed",
                                    severity: .medium, confidence: .confirmed, category: .persistence,
                                    asset: "\(profileLines.count) profile\(profileLines.count == 1 ? "" : "s")",
                                    evidence: "Installed for your account, and the Mac isn't managed by MDM.",
                                    why: "Profiles can trust extra root certificates, route traffic through a proxy or change security settings. Malware uses them to intercept HTTPS.",
                                    recommendation: "Open System Settings › General › Device Management and remove profiles you didn't install deliberately."))
        }

        var gaps = ["Login and background items need admin rights to list: run `sudo sfltool dumpbtm` to see them",
                    "system-wide configuration profiles and sudo rule contents also need admin rights"]
        if !cronChecked { gaps.insert("your crontab couldn't be read", at: 0) }
        func count(_ tag: String, _ word: String) -> String { CredentialInventory.plural(entries.filter { $0.tag == tag }.count, word) }
        let summary = count("Shell startup", "shell startup file") + ", " + count("Cron", "cron job") + ", " + count("SSH login key", "SSH login key") + "."
        return AuditSection(key: "startup", title: "Startup files and other persistence", symbol: "arrow.triangle.2.circlepath",
                            summary: summary, entries: entries, findings: findings,
                            coverage: .partial(gaps.joined(separator: "; ") + "."),
                            uncheckedRules: uncheckedRules, uncheckedEntryPrefixes: uncheckedPrefixes)
    }
}
