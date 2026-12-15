import Foundation
import Testing
@testable import FrangerCore

/// Network and trust settings, from sample tool output only: no test reads this Mac's settings.
@Suite struct NetworkAdminAuditTests {
    @Test func parsesToolOutput() {
        let p = NetworkAdminAudit.proxy("<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8888\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad.example/proxy.pac\n}\n")
        #expect(p.web == "127.0.0.1:8888" && p.secureWeb == nil && p.autoConfigURL == "http://wpad.example/proxy.pac")
        #expect(NetworkAdminAudit.dnsServers("DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 1.1.1.1\nresolver #2\n  nameserver[0] : 192.168.1.1\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 10.0.0.1\n")
                == ["192.168.1.1", "1.1.1.1"])
        let k = NetworkAdminAudit.kubeContexts("apiVersion: v1\nclusters:\n- cluster:\n    server: https://x\n  name: prod-eu\ncontexts:\n- context:\n    cluster: prod-eu\n    user: admin\n  name: eu-admin\n- name: dev\n  context:\n    cluster: kind-dev\n    user: me\ncurrent-context: eu-admin\nusers: []\n")
        #expect(k.contexts == [.init(name: "eu-admin", cluster: "prod-eu", user: "admin"), .init(name: "dev", cluster: "kind-dev", user: "me")])
        #expect(k.current == "eu-admin")
        #expect(NetworkAdminAudit.looksProduction("prod-eu") && NetworkAdminAudit.looksProduction("gke_x_live") && !NetworkAdminAudit.looksProduction("product-catalog"))
    }

    @Test func findingsFromInputs() throws {
        let profiles = #"{"SPConfigurationProfileDataType":[{"_name":"Computer Level","_items":[{"_name":"Helpful Ads","spconfigprofile_profile_identifier":"com.ads.helper","spconfigprofile_organization":"Ads Inc","_items":[{"_name":"Certificate","spconfigprofile_payload_type":"com.apple.security.root"},{"_name":"Proxy","spconfigprofile_payload_type":"com.apple.proxy.http.global"}]},{"_name":"Wi-Fi","spconfigprofile_profile_identifier":"com.home.wifi","_items":[{"_name":"Wi-Fi","spconfigprofile_payload_type":"com.apple.wifi.managed"}]}]}]}"#
        let s = NetworkAdminAudit.section(.init(
            proxy: "HTTPEnable : 1\nHTTPProxy : 10.0.0.9\nProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : http://u:\(String(repeating: "s", count: 200))secret@pac.example/p.pac\nProxyAutoDiscoveryEnable : 1\n",
            dns: "DNS configuration\nresolver #1\n  nameserver[0] : 9.9.9.9\n",
            userCerts: [.init(name: "mkcert dev CA", sha256: String(repeating: "a", count: 64)), .init(name: "mkcert dev CA", sha256: String(repeating: "b", count: 64))],
            adminCerts: [],
            profiles: Data(profiles.utf8), mdm: "Enrolled via DEP: No\nMDM enrollment: No\n",
            kubeconfig: "contexts:\n- context:\n    cluster: prod\n    user: admin\n  name: prod\ncurrent-context: prod\n"))
        let rules = s.findings.map(\.rule).sorted()
        #expect(rules == ["netadmin.kube-prod-default", "netadmin.pac-http", "netadmin.profile", "netadmin.proxy",
                          "netadmin.trusted-cert", "netadmin.trusted-cert", "netadmin.wpad"])
        // Two certificates with the same name are two entries (by fingerprint), each its own finding.
        #expect(Set(s.findings.filter { $0.rule == "netadmin.trusted-cert" }.map(\.id)).count == 2)
        // History compares the values themselves: a different DNS server or proxy is a change.
        #expect(s.entries.first { $0.id == "netadmin.proxy.Web proxy" }?.state == "10.0.0.9")
        #expect(s.findings.first { $0.rule == "netadmin.profile" }?.evidence.contains("trusts a root certificate, sets a proxy") == true)
        #expect(s.entries.contains { $0.id == "netadmin.dns" && $0.detail == "9.9.9.9" })
        // Logins in addresses are never shown or stored.
        let text = s.findings.map { $0.asset + $0.evidence }.joined() + s.entries.map { $0.id + $0.title + $0.detail }.joined()
        #expect(!text.contains("secret") && !text.contains("sss"))  // redacted before shortening
        let tokenPAC = NetworkAdminAudit.section(.init(proxy: "ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : https://pac.example/p.pac?token=abc123#x\n"))
        let pacText = tokenPAC.findings.map { $0.asset + $0.evidence }.joined() + tokenPAC.entries.map { $0.detail + ($0.state ?? "") }.joined()
        #expect(!pacText.contains("abc123") && pacText.contains("https://pac.example/p.pac"))
        #expect(s.findings.first { $0.rule == "netadmin.profile" }?.asset.contains("com.ads.helper") == true)
        #expect(NetworkAdminAudit.configURL("https://pac.example?u=me@corp/token=abc123") == "https://[unclear address] (with parameters, not shown)")
        let pacState = tokenPAC.entries.first { $0.id == "netadmin.proxy.pac" }?.state ?? ""
        #expect(!pacState.contains("#"), "\(pacState)")
        #expect(s.coverage == .partial("VPN and remote-management apps are listed with startup items, not here."))

        // On a managed Mac a risky profile is still reported, lower. Nothing gathered: gaps are named and their
        // findings aren't treated as resolved.
        let managed = NetworkAdminAudit.section(.init(profiles: Data(profiles.utf8), mdm: "MDM enrollment: Yes\n", kubeconfigUnreadable: true))
        #expect(managed.findings.first { $0.rule == "netadmin.profile" }?.severity == .low)
        #expect(managed.uncheckedEntryPrefixes.contains("netadmin.proxy.") && managed.uncheckedEntryPrefixes.contains("netadmin.cert.user."))
        #expect(managed.uncheckedRules.isSuperset(of: ["netadmin.proxy", "netadmin.wpad", "netadmin.trusted-cert", "netadmin.kube-prod-default"]))
    }
}
