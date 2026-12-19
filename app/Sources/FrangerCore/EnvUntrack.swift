import Foundation

extension EnvFileActions {
    /// Stage only the reviewed path. Git retains its normal safeguards for staged edits.
    public static func untrack(relativePath: String, projectRoot project: String) -> Outcome {
        guard let root = SecretScan.realpath(project),
              (root as NSString).resolvingSymlinksInPath == (project as NSString).standardizingPath ||
              root == project else { return .refused("The project path has changed.") }
        let path = root + "/" + relativePath
        let index = root + "/.git/index"
        var st = stat()
        guard !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !relativePath.split(separator: "/", omittingEmptySubsequences: false).contains(where: { ["", ".", "..", ".git"].contains($0) }),
              EnvParser.kind(forFileName: (relativePath as NSString).lastPathComponent) == .environment,
              SecretScan.realpath(path) == path, SecretScan.realpath(index) == index,
              lstat(index, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1,
              let (_, original) = readOwnRegular(path)
        else { return .refused("Expected an owned env file and a regular Git index in this project.") }
        guard let git = SecretHistoryScan.locateGit(), let ws = SecretScan.Workspace() else {
            return .refused("Couldn’t prepare Git. Check that Xcode Command Line Tools are installed.")
        }
        defer { ws.remove() }
        let env = SecretHistoryScan.environment(workspace: ws, gitBin: (git as NSString).deletingLastPathComponent)
        let profile = """
        (version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (allow file-write* (literal (param "INDEX")) (literal (param "LOCK")) (literal "/dev/null"))
        (deny process-exec)
        (allow process-exec (literal (param "GIT")))
        (deny process-fork)
        (deny appleevent-send)
        """
        func run(_ args: [String]) -> String? {
            let prefix = ["-D", "INDEX=" + index, "-D", "LOCK=" + index + ".lock", "-D", "GIT=" + git, "-p", profile,
                          git, "--no-pager", "--literal-pathspecs", "--git-dir=" + root + "/.git", "--work-tree=" + root,
                          "-c", "core.splitIndex=false", "-c", "core.ignoreCase=false"]
            let r = Subprocess.run("/usr/bin/sandbox-exec", prefix + args + ["--", relativePath],
                                   environment: env, currentDirectory: root)
            guard !r.timedOut, !r.truncated, r.status == 0 else { return nil }
            return r.stdout
        }
        let list = ["ls-files", "--cached", "-z"]
        guard run(list)?.utf8.elementsEqual((relativePath + "\0").utf8) == true,
              unchanged(path, original), unchanged(index, st) else {
            return .refused("Couldn’t verify a single tracked file. Check the project again.")
        }
        guard run(["rm", "--cached", "--quiet"]) != nil else {
            return .refused("Git couldn’t stage removal. Check for staged edits or a locked index and try again.")
        }
        guard run(list) == "", unchanged(path, original) else {
            return .refused("Git ran but the result couldn’t be verified. Check the file and Git status.")
        }
        return .untracked(project: project)
    }
}
