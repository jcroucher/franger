import Foundation

/// Files the user's settings say are fine (ScanSettings, read by the monitor command). The monitor uses them only to
/// quiet routine alerts about plain .env files: an AI agent opening one, or a first-time reader. Patterns of theft
/// (one program reading several kinds of credential, copies, unsigned programs, package scripts, decoys) ignore them.
public struct MonitorIgnores: Sendable, Equatable {
    public var names: [String]
    public var paths: Set<String>   // canonical, as events report them

    public init(names: [String] = [], paths: [String] = []) {
        self.names = names
        self.paths = Set(paths)
    }

    public var isEmpty: Bool { names.isEmpty && paths.isEmpty }

    public func matches(_ path: String) -> Bool {
        if paths.contains(path) { return true }
        let name = (path as NSString).lastPathComponent
        return names.contains { fnmatch($0, name, 0) == 0 }
    }

    /// The only kind of file ignores apply to.
    public static let quietable: Set<AssetCategory> = [.dotenv]

    func quiets(_ a: SensitiveAccess) -> Bool { Self.quietable.contains(a.category) && matches(a.path) }
}
