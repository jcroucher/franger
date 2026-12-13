import Foundation
import FrangerCore
import FrangerMonitor
import Network

let installUsage = """
  frangerctl install [--project DIR] [--allow-host HOST]... [--allow-write DIR]... [--allow-user-config] [--keep-env NAME]... [--print-profile] -- COMMAND...
      run a package install (npm, pnpm, yarn, bun, pip, uv, bundle) in a sandbox: no reads of credentials or other
      projects, writes only to the project and caches, network only to the package registries
  frangerctl install --check [--project DIR]   package-manager settings for a project (install scripts, release cooldown)
"""

/// frangerctl install (PLAN §5.3).
func runInstallCommand(_ argv: [String]) -> Int32 {
    var args = argv[...]
    var project = FileManager.default.currentDirectoryPath
    var extraHosts: [String] = [], extraWrites: [String] = [], keepEnv: [String] = []
    var allowUserConfig = false, printProfile = false, check = false
    var command: [String] = []
    while let a = args.first {
        args = args.dropFirst()
        switch a {
        case "--": command = Array(args); args = []
        case "--project": if let v = args.first { project = v; args = args.dropFirst() }
        case "--allow-host": if let v = args.first { extraHosts.append(v.lowercased()); args = args.dropFirst() }
        case "--allow-write": if let v = args.first { extraWrites.append(v); args = args.dropFirst() }
        case "--keep-env": if let v = args.first { keepEnv.append(v); args = args.dropFirst() }
        case "--allow-user-config": allowUserConfig = true
        case "--print-profile": printProfile = true
        case "--check": check = true
        default: print("unknown option \(a)\nusage:\n" + installUsage); return 2
        }
    }
    let home = CredentialInventory.defaultHome
    project = URL(fileURLWithPath: project).standardizedFileURL.resolvingSymlinksInPath().path
    let writes = extraWrites.map { URL(fileURLWithPath: $0).standardizedFileURL.path }

    if check {
        let findings = SafeInstall.settingsFindings(project: project, home: home, env: ProcessInfo.processInfo.environment)
        if findings.isEmpty { print("\(project): install scripts are off and a release cooldown is set (or this isn't a JavaScript project).") }
        for f in findings { print("[\(f.severity.label)] \(f.title)\n    \(f.why)\n    → \(f.recommendation)") }
        return 0
    }
    guard !command.isEmpty else { print("usage:\n" + installUsage); return 2 }
    guard let manager = SafeInstall.Manager.from(command: command) else {
        print("Not a package install Franger knows: \(command.joined(separator: " ")). Supported: npm, pnpm, yarn, bun, pip, uv, bundle.")
        return 2
    }
    guard project != home, project.hasPrefix(home + "/") || !project.hasPrefix("/Users/") else {
        print("Run this from the project folder (not your home folder), or pass --project.")
        return 2
    }

    let proxy: RegistryProxy
    do { proxy = try RegistryProxy() } catch { print("Couldn't start the registry proxy: \(error)"); return 1 }
    var options = SafeInstall.Options(home: home, project: project, manager: manager, proxyPort: proxy.port)
    options.allowUserConfig = allowUserConfig
    options.extraWrites = writes
    // Registries the project's own config names could be anything a cloned repo wants: confirm them first.
    let registries = SafeInstall.registries(options)
    var hosts = registries.trusted + extraHosts
    let unconfirmed = registries.fromProject.filter { !extraHosts.contains($0) }
    if !unconfirmed.isEmpty, !printProfile {
        let names = unconfirmed.map(IncidentResponse.visible).joined(separator: ", ")
        print("This project's config names other registries: \(names)")
        if isatty(STDIN_FILENO) != 0 {
            print("Allow the install to reach them? [y/N] ", terminator: "")
            fflush(stdout)
            if readLine()?.trimmingCharacters(in: .whitespaces).lowercased() == "y" { hosts += unconfirmed }
            else { print("Not allowed. Installs from them will fail.") }
        } else {
            print("Not allowed. If you trust them, add --allow-host for each.")
        }
    }
    proxy.hosts = hosts
    let profile = SafeInstall.profile(options)
    let (env, dropped) = SafeInstall.environment(base: ProcessInfo.processInfo.environment, proxyPort: proxy.port, keep: keepEnv)
    if printProfile { print(profile); return 0 }

    print("Safe install: \(command.joined(separator: " "))")
    print("  project      \(PathDisplay.familiar(project, home: home))")
    print("  network      only via Franger's proxy to " + proxy.hosts.joined(separator: ", "))
    print("  hidden       your home folder except caches and toolchains: SSH, cloud and Git credentials, browsers, Keychain, other projects")
    print("  blocked      password prompts and dialogs, Keychain, clipboard, opening apps, launchctl, ssh; writes outside the project")
    for c in SafeInstall.userConfig(options) where c.hasToken {
        print(allowUserConfig
              ? "  ! \(PathDisplay.familiar(c.path, home: home)) holds a token and is readable (--allow-user-config): install scripts can read it too."
              : "  · \(PathDisplay.familiar(c.path, home: home)) holds a token, so it's hidden. If a private package fails to install, re-run with --allow-user-config.")
    }
    for f in SafeInstall.settingsFindings(project: project, home: home, env: ProcessInfo.processInfo.environment) { print("  tip: \(f.title). \(f.recommendation)") }
    if !dropped.isEmpty {
        let shown = dropped.prefix(12).map(IncidentResponse.visible).joined(separator: ", ")
        print("  env          \(dropped.count) variable(s) left out: \(shown)\(dropped.count > 12 ? ", …" : ""). Pass one with --keep-env NAME.")
    }
    print("")

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
    process.arguments = ["-p", profile] + command
    process.currentDirectoryURL = URL(fileURLWithPath: project)
    process.environment = env
    // Ctrl-C reaches the install through the terminal's process group; don't let it end Franger first.
    signal(SIGINT, SIG_IGN)
    fflush(stdout)
    do { try process.run() } catch { print("Couldn't start the sandbox: \(error)"); return 1 }
    process.waitUntilExit()
    proxy.stop()

    let report = proxy.report()
    print("")
    if report.blocked.isEmpty {
        print("Safe install finished (exit \(process.terminationStatus)). No connections outside the registries were attempted through the proxy.")
    } else {
        print("Safe install finished (exit \(process.terminationStatus)). Blocked connections:")
        for (target, n) in report.blocked.sorted(by: { $0.key < $1.key }) {
            print("  ✗ \(IncidentResponse.visible(target))" + (n > 1 ? " ×\(n)" : ""))
        }
        print("If a package needs one of these to install, check why before allowing it with --allow-host.")
    }
    print("Reads of hidden files fail with \"Operation not permitted\" in the output above. Franger can't list them itself yet.")
    return process.terminationStatus
}

/// A CONNECT-only HTTP proxy on 127.0.0.1 that opens tunnels to the allowed registry hosts only. TLS stays end to
/// end: the proxy sees host names, never contents.
final class RegistryProxy: @unchecked Sendable {
    let listener: NWListener
    let queue = DispatchQueue(label: "franger.registry-proxy")
    private(set) var port: UInt16 = 0
    var hosts: [String] = []
    private var blocked: [String: Int] = [:]
    private var allowed: [String: Int] = [:]
    private var connections: [ObjectIdentifier: NWConnection] = [:]

    init() throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        params.acceptLocalOnly = true
        listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
            if case .failed = state { ready.signal() }
        }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, let p = listener.port?.rawValue, p != 0 else {
            listener.cancel()
            throw NSError(domain: "RegistryProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "listener didn't start"])
        }
        port = p
    }

    func stop() {
        queue.sync {
            listener.cancel()
            for c in connections.values { c.cancel() }
            connections.removeAll()
        }
    }

    func report() -> (blocked: [String: Int], allowed: [String: Int]) { queue.sync { (blocked, allowed) } }

    private func track(_ c: NWConnection) { connections[ObjectIdentifier(c)] = c }
    private func forget(_ c: NWConnection) { connections.removeValue(forKey: ObjectIdentifier(c)); c.cancel() }

    private func accept(_ client: NWConnection) {
        track(client)
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.queue.async { self?.forget(client) }
            default: break
            }
        }
        client.start(queue: queue)
        readHeader(client, buffer: Data())
    }

    /// Reads the request head (at most 8 KB), then decides.
    private func readHeader(_ client: NWConnection, buffer: Data) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, done, error in
            guard let self else { return }
            var buf = buffer
            if let data { buf.append(data) }
            if let end = buf.range(of: Data("\r\n\r\n".utf8)) {
                let head = String(decoding: buf[..<end.lowerBound], as: UTF8.self)
                self.handle(client, head: head, rest: buf[end.upperBound...])
            } else if buf.count >= 8192 || done || error != nil {
                self.respond(client, "400 Bad Request")
            } else {
                self.readHeader(client, buffer: buf)
            }
        }
    }

    private func respond(_ client: NWConnection, _ status: String) {
        client.send(content: Data("HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8),
                    completion: .contentProcessed { [weak self] _ in self?.queue.async { self?.forget(client) } })
    }

    private func handle(_ client: NWConnection, head: String, rest: Data) {
        let parts = head.split(separator: "\r\n").first?.split(separator: " ") ?? []
        guard parts.count >= 2 else { return respond(client, "400 Bad Request") }
        let method = parts[0].uppercased(), target = String(parts[1])
        guard method == "CONNECT", let (host, port) = Self.split(target) else {
            // Plain-http requests aren't relayed: registries are reached over TLS.
            blocked["\(method) \(target.prefix(200))", default: 0] += 1
            return respond(client, "405 Method Not Allowed")
        }
        guard SafeInstall.allows(host: host, port: port, hosts: hosts) else {
            blocked["\(host):\(port)", default: 0] += 1
            return respond(client, "403 Forbidden")
        }
        allowed[host, default: 0] += 1
        let upstream = NWConnection(host: .init(host), port: .init(integerLiteral: UInt16(port)), using: .tcp)
        track(upstream)
        upstream.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                client.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in
                    if !rest.isEmpty { upstream.send(content: rest, completion: .contentProcessed { _ in }) }
                    self.pipe(from: client, to: upstream)
                    self.pipe(from: upstream, to: client)
                })
            case .failed, .waiting:
                self.queue.async { self.forget(upstream) }
                self.respond(client, "502 Bad Gateway")
            case .cancelled:
                self.queue.async { self.forget(client) }
            default: break
            }
        }
        upstream.start(queue: queue)
    }

    private func pipe(from a: NWConnection, to b: NWConnection) {
        a.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                b.send(content: data, completion: .contentProcessed { sendError in
                    if sendError == nil { self.pipe(from: a, to: b) } else { self.queue.async { self.forget(a); self.forget(b) } }
                })
            }
            if done || error != nil {
                b.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                if error != nil { self.queue.async { self.forget(a); self.forget(b) } }
            } else if data == nil || data!.isEmpty {
                self.pipe(from: a, to: b)
            }
        }
    }

    /// "host:port" or "[v6]:port".
    static func split(_ target: String) -> (String, Int)? {
        guard let colon = target.lastIndex(of: ":"), let port = Int(target[target.index(after: colon)...]) else { return nil }
        var host = String(target[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return host.isEmpty ? nil : (host, port)
    }
}
