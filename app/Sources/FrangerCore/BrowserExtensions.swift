import Foundation

/// Browser extensions per profile (PLAN §5.4). Reads manifests and preference files only: never cookies,
/// history or saved passwords.
public enum BrowserExtensions {
    public struct Extension: Sendable, Hashable {
        public let browser: String
        public let profile: String
        public let id: String
        public let name: String
        public let version: String
        public let permissions: [String]
        public let installed: Date?
        public let sideloaded: Bool // loaded unpacked or from outside the browser's store
        public let enabled: Bool
    }

    static let chromium: [(String, String)] = [
        ("Chrome", "Library/Application Support/Google/Chrome"),
        ("Chrome Beta", "Library/Application Support/Google/Chrome Beta"),
        ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
        ("Edge", "Library/Application Support/Microsoft Edge"),
        ("Arc", "Library/Application Support/Arc/User Data"),
        ("Vivaldi", "Library/Application Support/Vivaldi"),
        ("Opera", "Library/Application Support/com.operasoftware.Opera"),
        ("Chromium", "Library/Application Support/Chromium"),
        ("Dia", "Library/Application Support/Dia/User Data"),
    ]

    /// Crypto wallets: the first thing stealers look for in a browser profile.
    public static let wallets: [String: String] = [
        "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask", "bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
        "hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet", "egjidjbpglichdcondbcbdnbeeppgdph": "Trust Wallet",
        "acmacodkjbdgmoleebolmdjonilkdbch": "Rabby", "dmkamcknogkgcdfhhbddcghachkejeap": "Keplr",
        "aholpfdialjgjfhomihkjbmgjidlcdno": "Exodus", "bhhhlbepdkbapadjdnnojkbgioiodbic": "Solflare",
        "mcohilncbfahbmgdjkbpemcciiolgcge": "OKX Wallet", "fnjhmkhhmkbjkkabndcnnogagogbneec": "Ronin",
        "ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink", "fhbohimaelbohpjbbldcngcnapndodjp": "Binance Wallet",
        "webextension@metamask.io": "MetaMask",
    ]

    /// Permissions that let an extension read or change what you see on every site, or reach outside the browser.
    static let broad: Set<String> = ["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "cookies", "webRequest",
                                     "webRequestBlocking", "debugger", "nativeMessaging", "proxy", "clipboardRead",
                                     "declarativeNetRequestWithHostAccess", "scripting", "management"]

    public static func inventory(home: String = CredentialInventory.defaultHome) -> (extensions: [Extension], browsers: [String]) {
        var all: [Extension] = [], found: [String] = []
        let fm = FileManager.default
        for (browser, rel) in chromium {
            let root = home + "/" + rel
            guard let names = try? fm.contentsOfDirectory(atPath: root) else { continue }
            found.append(browser)
            for profile in names.sorted() where profile == "Default" || profile.hasPrefix("Profile ") {
                all += chromiumProfile(browser: browser, dir: root + "/" + profile, profile: profileName(root + "/" + profile) ?? profile)
            }
        }
        let firefox = home + "/Library/Application Support/Firefox/Profiles"
        if let profiles = try? fm.contentsOfDirectory(atPath: firefox) {
            found.append("Firefox")
            for p in profiles.sorted() { all += firefoxProfile(dir: firefox + "/" + p, profile: p) }
        }
        return (all, found)
    }

    static func jsonObject(_ path: String, limit: Int = 32 << 20) -> [String: Any]? {
        guard let info = CredentialInventory.lstatInfo(path), info.isRegular, info.size < limit,
              let data = FileManager.default.contents(atPath: path) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    static func profileName(_ dir: String) -> String? {
        (jsonObject(dir + "/Preferences")?["profile"] as? [String: Any])?["name"] as? String
    }

    /// Chrome stores install details in Preferences or Secure Preferences under extensions.settings.
    static func chromiumProfile(browser: String, dir: String, profile: String) -> [Extension] {
        var settings: [String: Any] = [:]
        var hasRegistry = false
        for file in ["Preferences", "Secure Preferences"] {
            guard let s = (jsonObject(dir + "/" + file)?["extensions"] as? [String: Any])?["settings"] as? [String: Any] else { continue }
            hasRegistry = true
            settings.merge(s) { a, _ in a }
        }
        var result: [Extension] = []
        let extDir = dir + "/Extensions"
        var ids = Set((try? FileManager.default.contentsOfDirectory(atPath: extDir)) ?? [])
        // Unpacked extensions live elsewhere: listed only in settings, with their path.
        for (id, value) in settings where ((value as? [String: Any])?["location"] as? Int) == 4 { ids.insert(id) }
        for id in ids.sorted() where id.count == 32 && id.allSatisfy({ ("a"..."p").contains($0) }) {
            // Chromium can leave version folders behind after removal. Fall back to manifests
            // only for profiles without a readable extension registry.
            if hasRegistry && settings[id] == nil { continue }
            let s = settings[id] as? [String: Any] ?? [:]
            let location = s["location"] as? Int ?? 1
            if location == 5 || location == 10 { continue } // built into the browser
            var manifestDir: String?
            if location == 4, let path = s["path"] as? String {
                manifestDir = path
            } else if let versions = try? FileManager.default.contentsOfDirectory(atPath: extDir + "/" + id) {
                manifestDir = versions.filter { !$0.hasPrefix(".") }.sorted().last.map { extDir + "/" + id + "/" + $0 }
            }
            let manifest = manifestDir.flatMap { jsonObject($0 + "/manifest.json", limit: 4 << 20) } ?? (s["manifest"] as? [String: Any]) ?? [:]
            guard !manifest.isEmpty else { continue }
            var name = manifest["name"] as? String ?? id
            if name.hasPrefix("__MSG_"), let dir = manifestDir { name = localised(name, dir: dir, defaultLocale: manifest["default_locale"] as? String) ?? id }
            let perms = ((manifest["permissions"] as? [Any]) ?? []).compactMap { $0 as? String }
                + ((manifest["host_permissions"] as? [Any]) ?? []).compactMap { $0 as? String }
                + (((manifest["content_scripts"] as? [[String: Any]]) ?? []).flatMap { ($0["matches"] as? [String]) ?? [] })
            let installed = (s["install_time"] as? String).flatMap(Int64.init).map { Date(timeIntervalSince1970: Double($0) / 1_000_000 - 11_644_473_600) }
            let fromStore = s["from_webstore"] as? Bool ?? (location == 1)
            let disabled = (s["state"] as? Int) == 0 || !((s["disable_reasons"] as? [Any])?.isEmpty ?? true) || ((s["disable_reasons"] as? Int).map { $0 != 0 } ?? false)
            result.append(Extension(browser: browser, profile: profile, id: id, name: name, version: manifest["version"] as? String ?? "?",
                                    permissions: Array(Set(perms)).sorted(), installed: installed,
                                    sideloaded: location == 4 || location == 8 || (!fromStore && location == 1), enabled: !disabled))
        }
        return result
    }

    static func localised(_ key: String, dir: String, defaultLocale: String?) -> String? {
        let name = key.dropFirst("__MSG_".count).dropLast(2).lowercased()
        for locale in [defaultLocale, "en", "en_US"].compactMap({ $0 }) {
            guard let messages = jsonObject(dir + "/_locales/" + locale + "/messages.json", limit: 1 << 20) else { continue }
            for (k, v) in messages where k.lowercased() == name {
                if let m = (v as? [String: Any])?["message"] as? String { return m }
            }
        }
        return nil
    }

    static func firefoxProfile(dir: String, profile: String) -> [Extension] {
        guard let addons = jsonObject(dir + "/extensions.json")?["addons"] as? [[String: Any]] else { return [] }
        return addons.compactMap { a in
            guard a["type"] as? String == "extension", let id = a["id"] as? String else { return nil }
            let location = a["location"] as? String ?? ""
            // Only Firefox's own add-ons. app-system-user/-share/-local are folders anyone can drop add-ons into.
            if ["app-builtin", "app-system-defaults", "app-system-addons"].contains(location) { return nil }
            let outsideProfile = location != "app-profile" && location != "app-system-defaults"
            let user = a["userPermissions"] as? [String: Any] ?? [:]
            let perms = ((user["permissions"] as? [String]) ?? []) + ((user["origins"] as? [String]) ?? [])
            let name = (a["defaultLocale"] as? [String: Any])?["name"] as? String ?? id
            let installed = (a["installDate"] as? Double).map { Date(timeIntervalSince1970: $0 / 1000) }
            return Extension(browser: "Firefox", profile: profile.components(separatedBy: ".").last ?? profile, id: id, name: name,
                             version: a["version"] as? String ?? "?", permissions: Array(Set(perms)).sorted(), installed: installed,
                             sideloaded: (a["signedState"] as? Int).map { $0 <= 0 } ?? false || outsideProfile,
                             enabled: a["active"] as? Bool ?? true)
        }
    }

    public static func run(home: String = CredentialInventory.defaultHome, now: Date = Date()) -> AuditSection {
        let (exts, browsers) = inventory(home: home)
        var entries: [AuditEntry] = [], findings: [Finding] = []
        let recent = now.addingTimeInterval(-14 * 86_400)
        for e in exts.sorted(by: { ($0.browser, $0.name.lowercased()) < ($1.browser, $1.name.lowercased()) }) {
            var flags: [String] = []
            let wallet = wallets[e.id]
            let broadPerms = e.permissions.filter { broad.contains($0) || $0.hasPrefix("*://*") || $0 == "<all_urls>" }
            if let wallet { flags.append("crypto wallet (\(wallet))") }
            if e.sideloaded { flags.append("not installed from the browser's store") }
            if let d = e.installed, d > recent { flags.append("added " + d.formatted(.relative(presentation: .named))) }
            if !broadPerms.isEmpty { flags.append("can read and change every site") }
            entries.append(AuditEntry(id: "\(e.browser).\(e.profile).\(e.id)", title: e.name,
                                      detail: "\(e.browser) · \(e.profile) · v\(e.version)" + (e.enabled ? "" : " · disabled"),
                                      tag: wallet != nil ? "Wallet" : e.browser, flags: flags))
            let asset = "\(e.name) (\(e.browser), \(e.profile))"
            if e.sideloaded && e.enabled {
                findings.append(Finding(rule: "browser.sideloaded", title: "Browser extension installed outside the store",
                                        severity: broadPerms.isEmpty ? .medium : .high, confidence: .likely, category: .system, asset: asset,
                                        evidence: "ID \(e.id), version \(e.version)" + (broadPerms.isEmpty ? "" : "; can read and change every site"),
                                        why: "Extensions loaded from a folder skip the store's review. Malware installs them this way to steal sessions and wallet keys.",
                                        recommendation: "If you didn't load it yourself for development, remove it and sign out of your accounts in that browser profile."))
            } else if e.enabled, !broadPerms.isEmpty, let d = e.installed, d > recent {
                findings.append(Finding(rule: "browser.recent-broad", title: "New extension can read every site",
                                        severity: .low, confidence: .possible, category: .system, asset: asset,
                                        evidence: "Added \(d.formatted(date: .abbreviated, time: .omitted)); permissions: " + broadPerms.prefix(5).joined(separator: ", "),
                                        why: "An extension with access to every site can read pages, forms and session cookies.",
                                        recommendation: "Check you meant to install it, and that it comes from the developer you expect."))
            }
        }
        let summary = browsers.isEmpty ? "No supported browsers found."
            : CredentialInventory.plural(exts.count, "extension") + " in \(browsers.joined(separator: ", ")); "
                + CredentialInventory.plural(entries.filter { $0.tag == "Wallet" }.count, "wallet") + "."
        return AuditSection(key: "browser", title: "Browser extensions", symbol: "puzzlepiece.extension", summary: summary,
                            entries: entries, findings: findings,
                            coverage: .partial("Safari extensions and which profiles sync passwords aren't checked yet."))
    }
}
