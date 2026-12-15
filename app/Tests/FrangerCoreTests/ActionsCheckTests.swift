import Foundation
import Testing
@testable import FrangerCore

/// GitHub Actions workflow rules (plan B2). Synthetic workflows only.
@Suite struct ActionsCheckTests {
    func rules(_ yaml: String) -> [String: [ActionsCheck.Item]] {
        Dictionary(grouping: ActionsCheck.checkWorkflow(yaml, file: ".github/workflows/x.yml"), by: \.rule)
    }

    @Test func hostileWorkflow() {
        let r = rules(#"""
        name: triage
        on:
          pull_request_target:
            types: [opened]
          issue_comment:
        permissions: write-all
        jobs:
          build:
            runs-on: ubuntu-latest
            env:
              ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}   # the PR's own code
              - name: greet
                run: |
                  echo "Thanks for: ${{ github.event.issue.title }}"
                  npm ci && npm test
              - uses: tj-actions/changed-files@v45
              - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
                with:
                  script: |
                    const b = `${{ github.event.comment.body }}`
          call:
            uses: org/repo/.github/workflows/reuse.yml@main
            secrets: inherit
        """#)
        #expect(r["actions.pwn-request"]?.first?.severity == .critical)
        #expect(r["actions.pwn-request"]?.first?.line == 15)
        let inj = r["actions.script-injection"] ?? []
        #expect(inj.count == 2 && inj.allSatisfy { $0.severity == .high })
        #expect(inj.map(\.line).sorted() == [18, 24], "\(inj.map(\.line))")
        #expect(r["actions.unpinned"]?.first?.severity == .medium)
        #expect(r["actions.unpinned"]?.first?.summary.contains("tj-actions/changed-files@v45") == true)
        #expect(r["actions.unpinned"]?.first?.summary.contains("github-script") == false) // pinned by SHA
        #expect(r["actions.permissions"]?.first?.severity == .medium)
        #expect(r["actions.unsafe-commands"]?.first?.severity == .high)
        #expect(r["actions.secrets-inherit"]?.first?.severity == .low)
    }

    @Test func ordinaryWorkflowIsQuiet() {
        let r = rules(#"""
        on: [push, pull_request]
        permissions:
          contents: read
        jobs:
          test:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
              - run: echo "${{ github.sha }} ${{ github.event.pull_request.number }}"
              - run: |
                  TITLE="$TITLE" ./check.sh
                env:
                  TITLE: ${{ github.event.pull_request.title }}
        """#)
        #expect(r.isEmpty, "\(r.keys)")
    }

    @Test func injectionWithoutPrivilegeIsMediumAndFirstPartyTagsAreLow() {
        let r = rules("""
        "on":
          - pull_request
        jobs:
          a:
            runs-on: [self-hosted, linux]
            steps:
              - uses: actions/setup-node@v4
              - run: echo ${{ github.head_ref }}
        """)
        #expect(r["actions.script-injection"]?.first?.severity == .medium)
        #expect(r["actions.unpinned"]?.first?.severity == .low)
        #expect(r["actions.permissions"]?.first?.severity == .low)
        #expect(r["actions.self-hosted"]?.first?.severity == .medium)
        #expect(r["actions.pwn-request"] == nil)
    }

    @Test func readerHandlesYAMLShapes() {
        let doc = ActionsCheck.Doc("\u{FEFF}on: # comment\r\n  workflow_run:\r\n    workflows: [ci]\r\njobs:\r\n  x:\r\n    steps:\r\n      - name: 'a # not a comment'\r\n        run: >-\r\n          git fetch origin pull/1/head\r\n\r\n          && make\r\n      - run: echo done\r\n")
        #expect(doc.triggers() == ["workflow_run"])
        #expect(doc.lines.first { $0.key == "name" }?.value == "'a # not a comment'")
        let scripts = doc.scripts()
        #expect(scripts.count == 2)
        #expect(scripts[0].1.contains("&& make"))
        #expect(scripts[1].1 == "echo done")
        let r = rules("on:\n  workflow_run:\njobs:\n  x:\n    steps:\n      - run: gh pr checkout ${{ github.event.workflow_run.head_branch }}\n")
        #expect(r["actions.pwn-request"]?.first?.severity == .critical)
        #expect(r["actions.script-injection"]?.first?.severity == .high)
    }

    @Test func readsOnlyPlainWorkflowFiles() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("franger-actions-\(UUID().uuidString)").path
        defer { try? fm.removeItem(atPath: root) }
        let wf = root + "/p/.github/workflows"
        try fm.createDirectory(atPath: wf, withIntermediateDirectories: true)
        try "on: push\npermissions: write-all\n".write(toFile: wf + "/a.yml", atomically: false, encoding: .utf8)
        try "on: push\npermissions: write-all\n".write(toFile: root + "/outside.yml", atomically: false, encoding: .utf8)
        try fm.createSymbolicLink(atPath: wf + "/b.yaml", withDestinationPath: root + "/outside.yml")
        try "not a workflow".write(toFile: wf + "/README.md", atomically: false, encoding: .utf8)
        let r = ActionsCheck.check(root + "/p")
        #expect(r.workflows == 1)
        #expect(r.skipped == [".github/workflows/b.yaml"])
        #expect(Set(r.items.map(\.file)) == [".github/workflows/a.yml"])
        // A linked .github folder isn't followed at all.
        try fm.createDirectory(atPath: root + "/q", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: root + "/q/.github", withDestinationPath: root + "/p/.github")
        #expect(ActionsCheck.check(root + "/q").workflows == 0)
        let section = ActionsCheck.section(projects: [root + "/p", root + "/q"])
        #expect(section.entries.count == 1 && section.coverage != .complete)
        #expect(section.findings.map(\.rule) == ["actions.permissions"])
    }
}
