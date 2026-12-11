@testable import FrangerSecrets
import Foundation
import Testing

struct CompatibilityTests {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("franger-compat-test-\(UUID().uuidString)").path

    func write(_ rel: String, _ text: String) throws {
        let path = root + "/" + rel
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try text.write(toFile: path, atomically: false, encoding: .utf8)
    }

    @Test func findsSetupsThatWouldReadCiphertext() throws {
        try write("config/application.rb", "require 'dotenv'\nDotenv.overload\n")
        try write("src/env.ts", "import dotenv from 'dotenv'\ndotenv.config({ override: true })\n")
        try write("compose.yaml", "services:\n  app:\n    env_file: .env\n")
        try write("package.json", #"{"scripts":{"dev":"dotenvx run -- next dev"}}"#)
        try write("app/settings.py", "from dotenv import load_dotenv\nload_dotenv(override=True)\n")
        let notes = Compatibility.scan(project: root)
        #expect(Set(notes.map(\.file)) == ["config/application.rb", "src/env.ts", "compose.yaml", "package.json", "app/settings.py"])
        #expect(notes.first { $0.file == "src/env.ts" }?.line == 2)
    }

    @Test func defaultsAndIgnoredPlacesAreQuiet() throws {
        try write("config/application.rb", "require 'dotenv'\nDotenv.load\n# Dotenv.overload\n")
        try write("src/env.js", "require('dotenv').config()\nconst x = { override: true } // not dotenv-related? file mentions dotenv though\n".replacingOccurrences(of: "override: true", with: "overrideX: true"))
        try write("compose.yaml", "services:\n  app:\n    environment:\n      API_KEY: ${API_KEY}\n")
        try write("node_modules/pkg/index.js", "require('dotenv').config({ override: true })\n")
        #expect(Compatibility.scan(project: root).isEmpty)
    }
}
