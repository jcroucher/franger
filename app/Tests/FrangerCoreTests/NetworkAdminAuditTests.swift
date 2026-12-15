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
        #expect(NetworkAdminAudit.trustedCerts("Number of trusted certs = 2\nCert 0: mkcert dev CA\n   Number of trust settings : 0\nCert 1: Proxyman CA\n") == ["mkcert dev CA", "Proxyman CA"])
        #expect(NetworkAdminAudit.trustedCerts("SecTrustSettingsCopyCertificates: No Trust Settings were found.\n").isEmpty)
        let k = NetworkAdminAudit.kubeContexts("apiVersion: v1\nclusters:\n- cluster:\n    server: https://x\n  name: prod-eu\ncontexts:\n- context:\n    cluster: prod-eu\n    user: admin\n  name: eu-admin\n- name: dev\n  context:\n    cluster: kind-dev\n    user: me\ncurrent-context: eu-admin\nusers: []\n")
        #expect(k.contexts == [.init(name: "eu-admin", cluster: "prod-eu", user: "admin"), .init(name: "dev", cluster: "kind-dev", user: "me")])
        #expect(k.current == "eu-admin")
        #expect(NetworkAdminAudit.looksProduction("prod-eu") && NetworkAdminAudit.looksProduction("gke_x_live") && !NetworkAdminAudit.looksProduction("product-catalog"))
    }

    @Test func findingsFromInputs() throws {
        let profiles = #"{"SPConfigurationProfileDataType":[{"_name":"Computer Level","_items":[{"_name":"Helpful Ads","spconfigprofile_profile_identifier":"com.ads.helper","spconfigprofile_organization":"Ads Inc","_items":[{"_name":"Certificate","spconfigprofile_payload_type":"com.apple.security.root"},{"_name":"Proxy","spconfigprofile_payload_type":"com.apple.proxy.http.global"}]},{"_name":"Wi-Fi","spconfigprofile_profile_identifier":"com.home.wifi","_items":[{"_name":"Wi-Fi","spconfigprofile_payload_type":"com.apple.wifi.managed"}]}]}]}"#
        let s = NetworkAdminAudit.section(.init(
            proxy: "ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : http://u:secret@pac.example/p.pac\nProxyAutoDiscoveryEnable : 1\n",
            dns: "DNS configuration\nresolver #1\n  nameserver[0] : 9.9.9.9\n",
            userTrust: "Cert 0: Sneaky Root CA\n", adminTrust: "SecTrustSettingsCopyCertificates: No Trust Settings were found.\n",
            profiles: Data(profiles.utf8), mdm: "Enrolled via DEP: No\nMDM enrollment: No\n",
            kubeconfig: "contexts:\n- context:\n    cluster: prod\n    user: admin\n  name: prod\ncurrent-context: prod\n"))
        let rules = s.findings.map(\.rule).sorted()
        #expect(rules == ["netadmin.kube-prod-default", "netadmin.pac-http", "netadmin.profile", "netadmin.trusted-cert", "netadmin.wpad"])
        #expect(s.findings.first { $0.rule == "netadmin.profile" }?.evidence.contains("trusts a root certificate, sets a proxy") == true)
        #expect(s.entries.contains { $0.id == "netadmin.dns" && $0.detail == "9.9.9.9" })
        // Logins in addresses are never shown or stored.
        let text = s.findings.map { $0.asset + $0.evidence }.joined() + s.entries.map { $0.id + $0.title + $0.detail }.joined()
        #expect(!text.contains("secret"))
        #expect(s.coverage == .partial("VPN and remote-management apps are listed with startup items, not here."))

        // Enrolled in device management: profiles are expected, not flagged. Nothing gathered: gaps are named.
        let managed = NetworkAdminAudit.section(.init(profiles: Data(profiles.utf8), mdm: "MDM enrollment: Yes\n"))
        #expect(!managed.findings.contains { $0.rule == "netadmin.profile" })
        #expect(managed.uncheckedEntryPrefixes.contains("netadmin.proxy.") && managed.uncheckedEntryPrefixes.contains("netadmin.cert.user."))
    }
}
