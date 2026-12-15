import CryptoKit
import Foundation
import Security

/// Settings that decide where this Mac's traffic goes and whom it trusts (PLAN track D5): proxies and automatic
/// proxy configuration, DNS servers, extra trusted root certificates, configuration profiles, and which Kubernetes
/// cluster kubectl uses by default. Read-only: runs scutil, security, system_profiler and profiles with fixed
/// arguments, and reads ~/.kube/config. Needs no admin rights and shows no prompts.
public enum NetworkAdminAudit {
    // MARK: Parsing (pure, tested with sample output)

    public struct Proxy: Sendable, Equatable {
        public var web: String?, secureWeb: String?, socks: String?, autoConfigURL: String?, autoDiscovery = false
        public var any: Bool { web != nil || secureWeb != nil || socks != nil || autoConfigURL != nil || autoDiscovery }
    }

    /// `scutil --proxy`: "Key : value" lines.
    static func proxy(_ text: String) -> Proxy {
        var kv: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2 { kv[parts[0]] = parts[1] }
        }
        func on(_ k: String) -> Bool { kv[k] == "1" }
        func hostPort(_ h: String, _ p: String) -> String? { kv[h].map { $0 + (kv[p].map { ":" + $0 } ?? "") } }
        var p = Proxy()
        if on("HTTPEnable") { p.web = hostPort("HTTPProxy", "HTTPPort") ?? "on" }
        if on("HTTPSEnable") { p.secureWeb = hostPort("HTTPSProxy", "HTTPSPort") ?? "on" }
        if on("SOCKSEnable") { p.socks = hostPort("SOCKSProxy", "SOCKSPort") ?? "on" }
        if on("ProxyAutoConfigEnable") { p.autoConfigURL = kv["ProxyAutoConfigURLString"] ?? "on" }
        p.autoDiscovery = on("ProxyAutoDiscoveryEnable")
        return p
    }

    /// `scutil --dns`: the name servers of the main (unscoped) configuration, in order, without repeats.
    static func dnsServers(_ text: String) -> [String] {
        var out: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("DNS configuration (for scoped") { break }
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix("nameserver["), let colon = t.firstIndex(of: ":") else { continue }
            let ip = t[t.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if !ip.isEmpty, !out.contains(ip) { out.append(ip) }
        }
        return out
    }

    /// A certificate with custom trust settings: identified by its SHA-256 fingerprint (two certificates can share
    /// a name), shown by its name.
    public struct TrustedCert: Sendable, Equatable { public let name: String, sha256: String }

    /// Certificates with trust settings in a domain, read with the Security framework (no prompts). Nil when they
    /// couldn't be read; empty when there are none.
    static func trustSettingsCertificates(_ domain: SecTrustSettingsDomain) -> [TrustedCert]? {
        var list: CFArray?
        let status = SecTrustSettingsCopyCertificates(domain, &list)
        if status == errSecNoTrustSettings { return [] }
        guard status == errSecSuccess, let certs = list as? [SecCertificate] else { return nil }
        return certs.map { c in
            let data = SecCertificateCopyData(c) as Data
            return TrustedCert(name: (SecCertificateCopySubjectSummary(c) as String?) ?? "unnamed certificate",
                               sha256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
        }
    }

    public struct Profile: Sendable, Equatable {
        public let name: String, identifier: String, organization: String?, payloads: [String]
    }

    /// `system_profiler SPConfigurationProfileDataType -json`: every installed profile and its payload types.
    static func profiles(_ json: Data) -> [Profile]? {
        guard let root = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              let top = root["SPConfigurationProfileDataType"] as? [Any] else { return nil }
        var out: [Profile] = []
        func walk(_ v: Any) {
            if let d = v as? [String: Any] {
                if let id = d["spconfigprofile_profile_identifier"] as? String {
                    let payloads = (d["_items"] as? [[String: Any]] ?? []).compactMap {
                        ($0["spconfigprofile_payload_type"] as? String) ?? ($0["_name"] as? String)
                    }
                    out.append(Profile(name: d["_name"] as? String ?? id, identifier: id,
                                       organization: d["spconfigprofile_organization"] as? String, payloads: payloads))
                    return
                }
                d.values.forEach(walk)
            } else if let a = v as? [Any] {
                a.forEach(walk)
            }
        }
        walk(top)
        return out
    }

    /// Payload types that change whom the Mac trusts or where its traffic goes.
    static let riskyPayloads: [String: String] = [
        "com.apple.security.root": "trusts a root certificate", "com.apple.security.pkcs1": "adds a certificate",
        "com.apple.proxy.http.global": "sets a proxy", "com.apple.dnsSettings.managed": "sets DNS",
        "com.apple.dnsProxy.managed": "sets a DNS proxy", "com.apple.vpn.managed": "sets up a VPN",
        "com.apple.webcontent-filter": "filters web traffic", "com.apple.relay.managed": "routes traffic through a relay",
        "com.apple.mdm": "enrols the Mac in device management",
    ]

    public struct KubeContext: Sendable, Equatable { public let name: String, cluster: String, user: String }

    /// The contexts and current context in a kubeconfig. A small reader for the usual layout kubectl writes, not
    /// a full YAML parser: anything it doesn't recognise is skipped.
    static func kubeContexts(_ text: String) -> (contexts: [KubeContext], current: String?) {
        var contexts: [KubeContext] = [], current: String?
        var inContexts = false
        var name: String?, cluster: String?, user: String?
        func flush() {
            if let n = name { contexts.append(KubeContext(name: n, cluster: cluster ?? "", user: user ?? "")) }
            name = nil; cluster = nil; user = nil
        }
        func value(_ s: Substring) -> String {
            s.split(separator: ":", maxSplits: 1).last.map { $0.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\"'")) } ?? ""
        }
        for raw in text.split(whereSeparator: \.isNewline) {
            let indent = raw.prefix { $0 == " " }.count
            let t = raw.trimmingCharacters(in: .whitespaces)
            if indent == 0 && !t.hasPrefix("-") {
                if inContexts { flush() }
                inContexts = t == "contexts:"
                if t.hasPrefix("current-context:") { current = value(Substring(t)) }
                continue
            }
            guard inContexts else { continue }
            var item = t
            if item.hasPrefix("- ") { flush(); item = String(item.dropFirst(2)).trimmingCharacters(in: .whitespaces) }
            if item.hasPrefix("name:") { name = value(Substring(item)) }
            else if item.hasPrefix("cluster:") { cluster = value(Substring(item)) }
            else if item.hasPrefix("user:") { user = value(Substring(item)) }
        }
        if inContexts { flush() }
        return (contexts, current?.isEmpty == true ? nil : current)
    }

    /// A configuration-file address without its login, query and fragment.
    static func configURL(_ raw: String) -> String {
        let noLogin = GitConfigAudit.withoutLogin(raw)
        // An ambiguous address keeps nothing after the scheme: the rest may hold a password or token.
        if noLogin.contains("[unclear address]"), let r = noLogin.range(of: "://") {
            return String(noLogin[..<r.upperBound]) + "[unclear address] (with parameters, not shown)"
        }
        guard let cut = noLogin.firstIndex(where: { $0 == "?" || $0 == "#" }) else { return noLogin }
        return String(noLogin[..<cut]) + " (with parameters, not shown)"
    }

    static func looksProduction(_ s: String) -> Bool {
        s.lowercased().range(of: #"(^|[^a-z])(prod|production|prd|live)([^a-z]|$)"#, options: .regularExpression) != nil
    }

    // MARK: Section

    public struct Inputs: Sendable {
        public var proxy: String?, dns: String?, userCerts: [TrustedCert]?, adminCerts: [TrustedCert]?, profiles: Data?, mdm: String?
        public var kubeconfig: String?, kubeconfigUnreadable = false
        public init(proxy: String? = nil, dns: String? = nil, userCerts: [TrustedCert]? = nil, adminCerts: [TrustedCert]? = nil,
                    profiles: Data? = nil, mdm: String? = nil, kubeconfig: String? = nil, kubeconfigUnreadable: Bool = false) {
            self.proxy = proxy; self.dns = dns; self.userCerts = userCerts; self.adminCerts = adminCerts
            self.profiles = profiles; self.mdm = mdm; self.kubeconfig = kubeconfig; self.kubeconfigUnreadable = kubeconfigUnreadable
        }
    }

    /// Reads this Mac (or nothing Mac-level in screenshot mode) and the kubeconfig in `home`.
    public static func gather(home: String = CredentialInventory.defaultHome) -> Inputs {
        var i = Inputs()
        if !ScanDemo.isOn {
            // A tool that failed, timed out or was cut short gives nil: that part is reported as not checked.
            func out(_ exe: String, _ args: [String], timeout: TimeInterval = 10) -> String? {
                let r = Subprocess.run(exe, args, timeout: timeout)
                return r.status == 0 && !r.timedOut && !r.truncated ? r.stdout : nil
            }
            i.proxy = out("/usr/sbin/scutil", ["--proxy"])
            i.dns = out("/usr/sbin/scutil", ["--dns"])
            i.userCerts = trustSettingsCertificates(.user)
            i.adminCerts = trustSettingsCertificates(.admin)
            let sp = Subprocess.run("/usr/sbin/system_profiler", ["SPConfigurationProfileDataType", "-json"], timeout: 30, maxOutput: 8 << 20)
            if sp.status == 0, !sp.timedOut, !sp.truncated { i.profiles = Data(sp.stdout.utf8) }
            i.mdm = out("/usr/bin/profiles", ["status", "-type", "enrollment"])
        }
        let kube = home + "/.kube/config"
        if let data = CredentialInventory.readFollowingLinks(kube, limit: 4 << 20).data {
            i.kubeconfig = String(decoding: data, as: UTF8.self)
        } else if CredentialInventory.lstatInfo(kube) != nil {
            i.kubeconfigUnreadable = true
        }
        return i
    }

    public static func run(home: String = CredentialInventory.defaultHome) -> AuditSection { section(gather(home: home)) }

    public static func section(_ i: Inputs) -> AuditSection {
        var entries: [AuditEntry] = [], findings: [Finding] = [], gaps: [String] = []
        func show(_ s: String) -> String { DependencyScan.display(GitConfigAudit.withoutLogin(s), limit: 120) }
        func finding(_ rule: String, _ title: String, _ severity: Severity, _ confidence: Confidence, asset: String,
                     evidence: String, why: String, fix: String, category: FindingCategory = .network) {
            findings.append(Finding(rule: "netadmin." + rule, title: title, severity: severity, confidence: confidence, category: category,
                                    asset: asset, evidence: evidence, why: why, recommendation: fix))
        }

        // Proxies
        if let text = i.proxy {
            let p = proxy(text)
            for (label, value) in [("Web proxy", p.web), ("Secure web proxy", p.secureWeb), ("SOCKS proxy", p.socks)] {
                guard let value else { continue }
                entries.append(AuditEntry(id: "netadmin.proxy.\(label)", title: label, detail: show(value), tag: "Proxy",
                                          flags: ["traffic goes through it"], state: show(value)))
            }
            if let raw = p.autoConfigURL {
                let insecure = raw.lowercased().hasPrefix("http://")
                // Shown and saved as scheme, host, port and path only: a query or fragment can carry a token. (So a
                // change to only those parts isn't recorded: no hash of them is kept, as it could be guessed back.)
                let pac = configURL(raw)
                entries.append(AuditEntry(id: "netadmin.proxy.pac", title: "Automatic proxy configuration", detail: show(pac), tag: "Proxy",
                                          flags: insecure ? ["fetched without encryption"] : [], state: show(pac)))
                if !insecure {
                    finding("pac", "Proxy settings come from a configuration file", .low, .possible, asset: show(pac),
                            evidence: "The automatic proxy configuration file comes from \(show(pac)).",
                            why: "Whoever controls that file decides which proxy your web traffic goes through.",
                            fix: "Check it's your employer's or a tool you use. Otherwise turn it off in System Settings › Network › Details › Proxies.")
                }
                if insecure {
                    finding("pac-http", "Proxy settings are fetched without encryption", .medium, .confirmed, asset: show(pac),
                            evidence: "The automatic proxy configuration file comes from \(show(pac)).",
                            why: "Anyone on the same network can answer that request and send all your web traffic through a proxy they control.",
                            fix: "Use an https:// address for the configuration file, or ask whoever manages this Mac. If you don't know why it's set, turn it off in System Settings › Network › Details › Proxies.")
                }
            }
            if p.autoDiscovery {
                entries.append(AuditEntry(id: "netadmin.proxy.wpad", title: "Automatic proxy discovery", detail: "on", tag: "Proxy", flags: ["any network can offer a proxy"]))
                finding("wpad", "Any network can set your proxy", .medium, .confirmed, asset: "Automatic proxy discovery",
                        evidence: "Automatic proxy discovery (WPAD) is on.",
                        why: "On a café or hotel network, the network itself can tell this Mac to send web traffic through its proxy.",
                        fix: "Turn it off in System Settings › Network › Details › Proxies, unless your workplace network needs it.")
            }
            if p.web != nil || p.secureWeb != nil || p.socks != nil {
                finding("proxy", "Web traffic goes through a proxy", .low, .possible, asset: [p.web, p.secureWeb, p.socks].compactMap { $0 }.map(show).joined(separator: ", "),
                        evidence: "A proxy is set in the network settings.",
                        why: "A proxy sees every site you visit, and can read traffic if this Mac also trusts its certificate. Malware sets proxies to intercept logins.",
                        fix: "Check you, your employer or a debugging tool (Charles, Proxyman) set it. Otherwise remove it in System Settings › Network › Details › Proxies.")
            }
        } else { gaps.append("proxies") }

        // DNS
        if let text = i.dns {
            // One entry: changing Wi-Fi network changes the servers, which should read as one change, not many.
            let servers = dnsServers(text)
            if !servers.isEmpty {
                let list = servers.map(show).joined(separator: ", ")
                entries.append(AuditEntry(id: "netadmin.dns", title: "DNS servers", detail: list, tag: "DNS", state: list))
            }
        } else { gaps.append("DNS") }

        // Extra trusted root certificates
        for (domain, list, who) in [("user", i.userCerts, "your account"), ("admin", i.adminCerts, "all accounts")] {
            guard let list else { gaps.append("trusted certificates (\(domain))"); continue }
            for c in list {
                let short = String(c.sha256.prefix(16))
                entries.append(AuditEntry(id: "netadmin.cert.\(domain).\(c.sha256)", title: show(c.name), detail: "trust settings for \(who) · SHA-256 \(short)…",
                                          tag: "Certificate", flags: ["can vouch for any website"]))
                finding("trusted-cert", "Extra trusted certificate: " + show(c.name), .medium, .possible, asset: show(c.name) + " (" + domain + ", SHA-256 " + short + "…)",
                        evidence: "\"\(show(c.name))\" (SHA-256 \(c.sha256)) has custom trust settings for \(who).",
                        why: "A certificate trusted this way can vouch for any website, so whoever holds its private key can read and change your encrypted traffic.",
                        fix: "Development tools add these (mkcert, Charles, Proxyman, corporate VPNs). If you don't recognise it, delete it in Keychain Access, and check for a proxy too.",
                        category: .system)
            }
        }

        // Configuration profiles
        let enrolled = i.mdm.map { $0.contains("MDM enrollment: Yes") } ?? false
        let automated = i.mdm.map { $0.contains("Enrolled via DEP: Yes") } ?? false
        if let data = i.profiles, let list = profiles(data) {
            for p in list {
                let risky = p.payloads.compactMap { riskyPayloads[$0] }
                entries.append(AuditEntry(id: "netadmin.profile.\(p.identifier)", title: show(p.name),
                                          detail: (p.organization.map { show($0) + " · " } ?? "") + show(p.identifier), tag: "Profile", flags: risky))
                // Franger can't tell which profiles the management server installed: on a managed Mac each one is
                // still reported, lower, so a hand-installed one isn't hidden among them. Automated enrolment's
                // own management profile is expected.
                let isManagementProfile = p.payloads.contains("com.apple.mdm")
                if !risky.isEmpty, !(automated && isManagementProfile && risky.count == 1) {
                    finding("profile", "Configuration profile changes trust or traffic", enrolled ? .low : .high, enrolled ? .possible : .likely,
                            asset: show(p.name) + " (" + show(p.identifier) + ")",
                            evidence: "\(show(p.identifier))" + (p.organization.map { " from " + show($0) } ?? "") + ": " + risky.joined(separator: ", ") + "."
                                + (enrolled ? " This Mac is managed, so it may come from your organisation." : " This Mac isn't enrolled in device management."),
                            why: "Profiles installed by hand are a known way for adware and stealers to add a root certificate or proxy and read your traffic.",
                            fix: "If you didn't install it on purpose (for work Wi-Fi or a VPN), remove it in System Settings › General › Device Management.",
                            category: .system)
                }
            }
        } else { gaps.append("configuration profiles") }
        if enrolled { entries.append(AuditEntry(id: "netadmin.mdm", title: "Device management", detail: "enrolled", tag: "Profile")) }

        // kubectl's default cluster
        if i.kubeconfigUnreadable { gaps.append("kubeconfig") }
        if let text = i.kubeconfig {
            let (contexts, current) = kubeContexts(text)
            for c in contexts {
                let prod = looksProduction(c.name) || looksProduction(c.cluster)
                entries.append(AuditEntry(id: "netadmin.kube.\(c.name)", title: show(c.name), detail: "cluster " + show(c.cluster) + (c.name == current ? " · current" : ""),
                                          tag: "Kubernetes", flags: prod ? ["looks like production"] : []))
            }
            if let current, let c = contexts.first(where: { $0.name == current }), looksProduction(c.name) || looksProduction(c.cluster) {
                finding("kube-prod-default", "kubectl uses a production cluster by default", .medium, .possible, asset: show(current),
                        evidence: "current-context is \(show(current)) (cluster \(show(c.cluster))).",
                        why: "Every kubectl command, and every script or AI agent that runs one, goes to production unless it says otherwise.",
                        fix: "Switch the default to a non-production context (`kubectl config use-context NAME`), and name production explicitly with `--context` when you need it.",
                        category: .credentials)
            }
        }

        let summary = [
            entries.contains { $0.tag == "Proxy" } ? "proxy set" : "no proxy",
            CredentialInventory.plural(entries.filter { $0.tag == "Certificate" }.count, "extra trusted certificate"),
            CredentialInventory.plural(entries.filter { $0.tag == "Profile" && $0.id != "netadmin.mdm" }.count, "configuration profile"),
        ].joined(separator: " · ")
        return AuditSection(key: "netadmin", title: "Network and trust", symbol: "network.badge.shield.half.filled", summary: summary,
                            entries: entries, findings: findings,
                            coverage: gaps.isEmpty ? .partial("VPN and remote-management apps are listed with startup items, not here.")
                                                   : .partial("Couldn't check: " + gaps.joined(separator: ", ") + "."),
                            uncheckedRules: Set(gaps.flatMap { gap -> [String] in
                                switch gap {
                                case "proxies": ["netadmin.proxy", "netadmin.pac", "netadmin.pac-http", "netadmin.wpad"]
                                case "configuration profiles": ["netadmin.profile"]
                                case "kubeconfig": ["netadmin.kube-prod-default"]
                                case "DNS": []
                                default: ["netadmin.trusted-cert"]
                                }
                            }),
                            uncheckedEntryPrefixes: gaps.map { gap in
                                switch gap {
                                case "proxies": "netadmin.proxy."
                                case "DNS": "netadmin.dns"
                                case "configuration profiles": "netadmin.profile."
                                case "kubeconfig": "netadmin.kube."
                                default: gap.contains("user") ? "netadmin.cert.user." : "netadmin.cert.admin."
                                }
                            })
    }
}
