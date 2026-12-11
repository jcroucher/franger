import Testing
@testable import FrangerCore

@Suite struct EnvParserTests {
    @Test func classifiesFileNames() {
        #expect(EnvParser.kind(forFileName: ".env") == .environment)
        #expect(EnvParser.kind(forFileName: ".env.production") == .environment)
        #expect(EnvParser.kind(forFileName: ".env.example") == .template)
        #expect(EnvParser.kind(forFileName: ".env.local.sample") == .template)
        #expect(EnvParser.kind(forFileName: ".env.keys") == .dotenvxKeys)
        #expect(EnvParser.kind(forFileName: ".env.vault") == .vault)
        #expect(EnvParser.kind(forFileName: "production.env") == .environment)
        #expect(EnvParser.kind(forFileName: "environment.rb") == nil)
    }

    @Test func countsPlaintextEncryptedAndPlaceholders() {
        let s = EnvParser.summarise("""
        # comment
        DOTENV_PUBLIC_KEY="02abc"
        export STRIPE_SECRET_KEY=sk_live_notreal123
        DATABASE_URL="postgres://u:p@localhost/db"
        API_TOKEN=encrypted:BASE64DATA==
        APP_NAME=franger
        PASSWORD=changeme
        EMPTY=
        PLACEHOLDER=<your-key>
        """)
        #expect(s.names == ["DOTENV_PUBLIC_KEY", "STRIPE_SECRET_KEY", "DATABASE_URL", "API_TOKEN", "APP_NAME", "PASSWORD", "EMPTY", "PLACEHOLDER"])
        #expect(s.encrypted == 1)
        #expect(s.plaintext == 3) // STRIPE_SECRET_KEY, DATABASE_URL, APP_NAME
        #expect(s.likelySecretNames == ["STRIPE_SECRET_KEY", "DATABASE_URL"])
        #expect(!s.commandSubstitution)
    }

    @Test func handlesMultilineAndInlineComments() {
        let s = EnvParser.summarise("""
        PRIVATE_KEY="-----BEGIN KEY-----
        abc
        -----END KEY-----"
        PORT=3000 # web port
        NEXT=1
        """)
        #expect(s.names == ["PRIVATE_KEY", "PORT", "NEXT"])
        #expect(s.likelySecretNames == ["PRIVATE_KEY"])
    }

    @Test func detectsCommandSubstitutionExceptSingleQuoted() {
        #expect(EnvParser.summarise("X=\"$(curl evil)\"").commandSubstitution)
        #expect(EnvParser.summarise("X=$(whoami)").commandSubstitution)
        #expect(!EnvParser.summarise("X='$(literal)'").commandSubstitution)
    }

    @Test func fullyEncryptedFile() {
        let s = EnvParser.summarise("DOTENV_PUBLIC_KEY_PRODUCTION=\"03ff\"\nSECRET=\"encrypted:AAAA\"\n")
        #expect(s.encrypted == 1 && s.plaintext == 0)
    }

    @Test func summaryNeverContainsValues() {
        let secret = "sk_live_DO_NOT_LEAK_42"
        let s = EnvParser.summarise("STRIPE_KEY=\(secret)\n")
        #expect(!String(describing: s).contains(secret))
    }
}
