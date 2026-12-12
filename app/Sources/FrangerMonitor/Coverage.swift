import Foundation

/// What the monitor can and can't currently see. Shown prominently: a quiet monitor is only reassuring
/// if it is actually running and seeing everything (PLAN §5.5).
public struct CoverageGap: Sendable, Hashable, Identifiable {
    public enum Level: Int, Sendable, Comparable {
        case info, warning, problem
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    }
    public var id: String { text }
    public let level: Level
    public let text: String
}

public enum Coverage {
    /// The pipeline to start the monitor from a terminal that has Full Disk Access.
    public static func command(frangerctl: String = "frangerctl") -> String {
        "sudo /usr/bin/eslogger \(EventKind.esloggerArguments.joined(separator: " ")) --format json | \(frangerctl) monitor --stdin"
    }

    /// The pipeline for Franger's native client (developer mode, or full mode before the background extension).
    /// `frangerES` must be the root-owned installed copy (`NativeClientInstall`), never one the user can write.
    public static func nativeCommand(frangerctl: String = "frangerctl", frangerES: String = NativeClientInstall.path) -> String {
        let data = PathDisplay.canonical(MonitorStore.defaultDirectory)
        return "sudo \(frangerES) stream --home \"$HOME\" --data \(shellQuote(data)) | \(frangerctl) monitor --native-stdin"
    }

    public static func shellQuote(_ s: String) -> String {
        s.allSatisfy { $0.isLetter || $0.isNumber || "/._-".contains($0) } ? s : "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func gaps(_ h: MonitorHealth?, now: Date = Date()) -> [CoverageGap] {
        var out: [CoverageGap] = []
        guard let h else {
            out.append(.init(level: .problem, text: "Monitoring has never run on this Mac."))
            return out + standing(native: false)
        }
        let when = h.updatedAt.formatted(date: .abbreviated, time: .shortened)
        if h.isStale(now: now) {
            out.append(.init(level: .problem, text: "The monitor stopped reporting at \(when) without shutting down cleanly."))
        } else if h.provider == "replay" {
            out.append(.init(level: .problem, text: "Not running. The last run (\(when)) replayed a saved capture, not live activity."))
        } else if h.state == .stopped {
            out.append(.init(level: .problem, text: "Not running (stopped \(when))."))
        } else if h.state == .failed {
            out.append(.init(level: .problem, text: "Not running: \(h.lastError ?? "it failed to start") (\(when))."))
        }
        if h.dropped > 0 {
            out.append(.init(level: .problem, text: "macOS dropped \(h.dropped) events before Franger saw them, so some accesses may be missing."))
        }
        for v in h.schemaDrift {
            out.append(.init(level: .warning, text: "\(h.isNative ? "franger-es" : "eslogger") output format \(v) hasn't been checked against Franger yet; matches may be missed."))
        }
        for (type, n) in h.unknownShape.sorted(by: { $0.key < $1.key }) {
            out.append(.init(level: .warning, text: "\(n) \(type) event(s) had an unexpected layout and were ignored."))
        }
        if h.parseFailures > 0 {
            out.append(.init(level: .warning, text: "\(h.parseFailures) line(s) couldn't be read."))
        }
        if h.truncatedPaths > 0 {
            out.append(.init(level: .warning, text: "\(h.truncatedPaths) path(s) were too long and arrived cut short."))
        }
        if h.lines > 0 {
            // copyfile is rare (it never fired in the M4 live run), so only clone and rename say the subscription is right.
            let missing = [EventKind.clone, .rename].filter { h.byType[$0.rawValue] == nil }
            if !missing.isEmpty {
                out.append(.init(level: .warning, text: "No \(missing.map(\.rawValue).joined(separator: "/")) events seen: copies and moves of credential files go unnoticed unless \(h.isNative ? "franger-es" : "eslogger") reports them."))
            }
            let unverified = Set(h.byType.keys.compactMap(EventKind.init(rawValue:))).subtracting(MonitorHealth.verifiedKinds)
            if !unverified.isEmpty {
                out.append(.init(level: .info, text: "Reading of \(unverified.map(\.rawValue).sorted().joined(separator: ", ")) events follows Apple's field names but hasn't been confirmed in a live run yet."))
            }
        }
        return out + standing(native: h.isNative)
    }

    /// Limits that hold however well the monitor runs.
    public static func standing(native: Bool) -> [CoverageGap] {
        [
            native
                ? .init(level: .info, text: "Notification only for now: Franger's native client reports opens after they happen. Blocking comes with the gatekeeper (M6).")
                : .init(level: .info, text: "Notification only: eslogger reports opens after they happen and can't block them. Blocking needs Franger's native client (full or developer mode)."),
            .init(level: .info, text: "Not visible: Keychain reads through the Keychain API, memory reads, and anything sent over the network."),
            .init(level: .info, text: "A file being opened doesn't prove a secret was taken. Franger reports what it saw, nothing more."),
            .init(level: .info, text: "Copies made by reading and writing (as `cp` does) have no copy event; Franger reports them as possible copies when a create follows a credential read."),
            native
                ? .init(level: .info, text: "Started from your terminal for now, so it stops when the terminal closes. The background extension comes with the signed build (M5/M6).")
                : .init(level: .info, text: "Runs from your terminal, so its Full Disk Access is the terminal's. A background helper with its own permission needs a signed build (M5)."),
        ]
    }
}
