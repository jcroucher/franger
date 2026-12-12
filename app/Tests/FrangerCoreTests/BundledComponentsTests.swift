import Foundation
import Testing
@testable import FrangerCore

@Suite struct BundledComponentsTests {
    /// A throwaway Fake.app with one bundled "tool" and a manifest recording its hash.
    func makeApp() throws -> (Bundle, URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("franger-bc-\(UUID().uuidString)/Fake.app")
        let contents = root.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("Resources"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try #"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>test.fake</string></dict></plist>"#
            .write(to: contents.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)
        let tool = contents.appendingPathComponent("MacOS/tool")
        try Data("original".utf8).write(to: tool)
        let hash = BundledComponents.sha256(ofFileAt: tool.path)!
        let manifest = #"[{"name":"Tool","version":"1.0","source":"test","licence":"MIT","file":"Contents/MacOS/tool","sha256":"\#(hash)","upstreamSha256":""}]"#
        try manifest.write(to: contents.appendingPathComponent("Resources/components.json"), atomically: true, encoding: .utf8)
        return (try #require(Bundle(url: root)), tool)
    }

    @Test func verifiesThenSpotsChangesAndRemoval() throws {
        let (bundle, tool) = try makeApp()
        defer { try? FileManager.default.removeItem(at: tool.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()) }
        let c = try #require(BundledComponents.manifest(bundle: bundle).first)
        #expect(c.name == "Tool")
        #expect(BundledComponents.check(c, bundle: bundle) == .verified)
        #expect(BundledComponents.component(at: tool.path, bundle: bundle)?.name == "Tool")

        try Data("tampered".utf8).write(to: tool)
        #expect(BundledComponents.check(c, bundle: bundle) == .modified)

        try FileManager.default.removeItem(at: tool)
        #expect(BundledComponents.check(c, bundle: bundle) == .missing)
    }

    @Test func noManifestMeansNothingBundled() {
        #expect(BundledComponents.manifest(bundle: Bundle(for: BundleMarker.self)).isEmpty)
    }
}

private final class BundleMarker {}
