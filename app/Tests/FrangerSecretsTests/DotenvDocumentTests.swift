@testable import FrangerSecrets
import Foundation
import Testing

struct DotenvDocumentTests {
    let sample = """
        #!/usr/bin/env bash
        # comment
        export A=plain value   # trailing comment
        B='single $NOT_EXPANDED'
        C="line1\\nline2"
        D=`back tick`
        E=
        F="multi
        line"
        G_PLAIN=keep-me
        H: colon-style
        """

    @Test func parsesLikeDotenv() {
        let d = DotenvDocument(sample)
        #expect(d.values == [
            "A": "plain value", "B": "single $NOT_EXPANDED", "C": "line1\nline2", "D": "back tick", "E": "",
            "F": "multi\nline", "G_PLAIN": "keep-me", "H": "colon-style",
        ])
        #expect(d.issues.isEmpty)
    }

    @Test func encryptRoundTripKeepsLayout() throws {
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let d = DotenvDocument(sample)
        let (text, keys) = try d.encrypted(toPublicKey: pub, publicKeyName: "DOTENV_PUBLIC_KEY", fileName: ".env")
        #expect(keys == ["A", "B", "C", "D", "F", "H"]) // E empty, G_PLAIN stays plain
        #expect(text.hasPrefix("#!/usr/bin/env bash\n#/---")) // shebang stays first
        #expect(text.contains("# comment\n"))
        #expect(text.contains("# trailing comment"))
        #expect(text.contains("G_PLAIN=keep-me"))
        #expect(!text.contains("plain value") && !text.contains("line1") && !text.contains("colon-style"))

        let after = DotenvDocument(text)
        #expect(after.publicKeyEntry?.value == pub)
        var decrypted: [String: String] = [:]
        for (k, v) in after.values where !k.hasPrefix("DOTENV_PUBLIC_KEY") {
            decrypted[k] = Dotenvx.isEncrypted(v) ? try Dotenvx.decrypt(v, privateKey: priv) : v
        }
        #expect(decrypted == d.values)

        // Re-encrypting an encrypted file changes nothing and adds no second header.
        let (again, none) = try after.encrypted(toPublicKey: pub, publicKeyName: "DOTENV_PUBLIC_KEY", fileName: ".env")
        #expect(none.isEmpty)
        #expect(again == text)
    }

    @Test func flagsConstructsLoadersDisagreeOn() {
        let d = DotenvDocument("""
            A="$(whoami)"
            B=${HOME}/x
            C="tab\\there"
            D=abc#def
            E=abc #ok comment
            this is not an assignment
            A=again
            """)
        let kinds = d.issues.map { "\($0)".prefix(9) }
        #expect(d.issues.contains(.commandSubstitution(key: "A", line: 1)))
        #expect(d.issues.contains(.variableReference(key: "B", line: 2)))
        #expect(d.issues.contains(.escapes(key: "C", line: 3)))
        #expect(d.issues.contains(.hashInUnquotedValue(key: "D", line: 4)))
        #expect(!d.issues.contains(.hashInUnquotedValue(key: "E", line: 5)))
        #expect(d.issues.contains(.unparsedLine(line: 6)))
        #expect(d.issues.contains(.duplicateKey(key: "A", line: 7)))
        #expect(d.issues.filter(\.isBlocking).count == 2, "\(kinds)")
    }

    @Test func publicKeyNames() {
        #expect(DotenvDocument.publicKeyName(forFileName: ".env") == "DOTENV_PUBLIC_KEY")
        #expect(DotenvDocument.publicKeyName(forFileName: ".env.production") == "DOTENV_PUBLIC_KEY_PRODUCTION")
        #expect(DotenvDocument.publicKeyName(forFileName: ".env.production.local") == "DOTENV_PUBLIC_KEY_PRODUCTION_LOCAL")
        #expect(DotenvDocument.publicKeyName(forFileName: ".env.ci.txt") == "DOTENV_PUBLIC_KEY_CI")
    }

    @Test func crlfAndUnicode() throws {
        let d = DotenvDocument("A=1\r\nB=\"ünï ✓\"\r\n")
        #expect(d.values == ["A": "1", "B": "ünï ✓"])
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let (text, _) = try d.encrypted(toPublicKey: pub, publicKeyName: "DOTENV_PUBLIC_KEY", fileName: ".env")
        let v = DotenvDocument(text).values["B"]!
        #expect(try Dotenvx.decrypt(v, privateKey: priv) == "ünï ✓")
    }
}
