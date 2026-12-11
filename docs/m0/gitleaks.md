# Gitleaks — M0 feasibility review

Component: Gitleaks **v8.30.1** (tag is lightweight → commit `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`, 2026-03-12; latest release as of 2026-12-11). Licence MIT. Reviewed against PLAN §4.3, §7 and §10.

- Source read at the tag (shallow clone, nothing built or run from it). `file:line` citations below refer to that tree.
- Tests ran on the Homebrew binary `/opt/homebrew/Cellar/gitleaks/8.30.1/bin/gitleaks` (arm64, Go 1.26.1, `-trimpath=true`, stdlib regex engine, ad-hoc signed).
- All fixtures are synthetic, under the session scratchpad: fake AWS/GitHub-shaped tokens, `changeme` and other placeholders, a `.env`, a 29 MB file, symlinks pointing outside the root, git repos and a fake PEM key.

**Verdict:** usable as a **CLI subprocess** inside the sandboxed scanner worker, but only with a pinned config, the hardening flags below, a small source patch (or preflight check) and strict post-processing. Several defaults are unsafe for Franger.

---

## 1. Verified empirically

### Redaction (`--redact`, which means `--redact=100`)
- With `--redact`, every finding in JSON, SARIF and CSV had `Secret` = `REDACTED` and `Match` with the secret replaced (e.g. `API_SECRET=REDACTED`). I searched every output for each raw value, its SHA-1 and SHA-256, and its last 10 characters: **no hits** for dir, stdin, base64-decoded and multi-line PEM findings. `Line` is never serialised (`json:"-"`).
- **No redaction:** `Secret` and `Match` contain the full raw values.
- **`--redact=50`:** keeps the first half of each secret. Don't use it.
- **`Message` (the git commit message) is NOT redacted.** A fake token pasted into the message of a commit that also contained a finding appeared verbatim in the JSON, even with `--redact`. `Author` and `Email` are also verbatim.
- **Secrets in debug and trace logs, even with `--redact`:**
  - `-l debug` prints decoded base64 segments: `segment found: "<b64>" -> "token=ghp_…"`.
  - `-l trace` also prints raw `finding=` values for findings it skips through an allowlist.
  - `warn` and `error` were clean on all fixtures.
- **`Match` keeps the context around the secret.** For example, the URL rule gave `postgres://app:REDACTED@localhost`, which still shows the user and host.
- **`Fingerprint`** is `path:rule:line` (dir mode) or `commit:path:rule:line` (git mode). It contains no secret material and no hash of it, but it does contain the absolute path. `Entropy` (a float computed from the secret) and `StartColumn`/`EndColumn` (which give the match length) are minor side channels.
- **`-v`** prints findings to **stdout**, mixed in with a `-r -` report, so don't use it.

### Modes, exit codes, output
- Subcommands: `dir` (aliases `file`, `directory`), `git`, `stdin`. `detect` and `protect` are hidden and deprecated.
- **`-r -` sends the report to stdout.** Nothing touched disk: after a stdin run with cwd and `TMPDIR` set to empty folders, both stayed empty. `dir` and `git` both ran normally under `sandbox-exec` with `(deny network*)(deny file-write*)`, apart from writes to `/dev/null`, `/dev/stdout` and `/dev/stderr`.
- Exit codes observed:

  | Situation | Exit |
  |---|---|
  | No findings | 0 |
  | Findings | value of `--exit-code` (default **1**) |
  | Bad config or missing path | 1 |
  | Unknown flag | 126 |

  The default `--exit-code 1` collides with the error exit, so **set `--exit-code 2`**.
- **`--timeout` is unreliable in dir mode.** `--timeout 1` on the 29 MB file stopped after about 9.5 MB, but it logged a normal `leaks found: 5` and exited 2 (findings), **not** as a partial scan or error. Results are silently incomplete. (Git-mode timeout was not tested.)
- `--max-target-megabytes 5` skipped the 29 MB file with a WARN log that includes the path. **The default is unlimited**: without the flag, the file containing the secret was scanned and reported.
- `--max-archive-depth` defaults to 0, which skips archives completely. At 1, a token inside `bundle.zip` was found, with path `bundle.zip!deploy.sh`.
- `--max-decode-depth` defaults to 5. A base64-wrapped token was found, with tags `decoded:base64`, `decode-depth:1`.

### Symlinks (`dir --follow-symlinks`, default **false**)
- Default: a file symlink and a directory symlink that both point outside the root are **not followed**. Debug log: "skipping symlink".
- `--follow-symlinks`: **follows file symlinks outside the root** (finding `File=outside/target-secret.txt`, `SymlinkFile=root/link-to-outside.txt`). It never follows directory symlinks.
- **If the scan root itself is a symlink**, or the argument is a single symlinked file, Gitleaks scans nothing and exits 0, silently. Franger must resolve the root with `realpath` before passing it.

### Config and suppression injection from the scanned tree
- **A `.gitleaks.toml` in the scan root replaces the config** when `-c` isn't given. A one-line `[allowlist] paths=[".*"]` gave **0 findings**. With an explicit `-c`, the real finding came back.
- **A `.gitleaksignore` in the scan root is always applied.** There is no flag to turn it off. A planted fingerprint line suppressed a real finding even with `-c` and `-i <empty dir>`.
- **`# gitleaks:allow` on a line suppresses that finding** unless `--ignore-gitleaks-allow` is passed (verified).
- `GITLEAKS_CONFIG` and `GITLEAKS_CONFIG_TOML` env vars override the config (from source). Start the process with a clean environment.

### Git mode
- Found the token in `.env` after it was committed and then `git rm`'d. **Commit messages are not scanned**: a token present only in a message was not reported.
- **Running a git command from a hostile repo:** a repo-local `.git/config` with `diff.<x>.textconv`, plus a matching `.gitattributes`, **ran the command** during `gitleaks git`, because the default `git log -p` applies textconv. Adding `--log-opts="--no-textconv --no-ext-diff --full-history --all --diff-filter=tuxdb"` stopped it and still gave the same findings. `core.fsmonitor` and `diff.external` did not fire.
- `--platform none` skips the `git ls-remote --get-url` call (which doesn't use the network anyway).

### Custom config
- A Franger config with `[extend] useDefault = true` worked. It added a rule for URL-embedded passwords (which the default ruleset misses), plus placeholder allowlists.
- `changeme`, `your-api-key-here`, `${API_TOKEN}` and `xxxx…` were already ignored by the default config.
- **The default ruleset missed** `DB_PASSWORD=hunter2` (low entropy) and the password in `DATABASE_URL=postgres://user:pw@…`.

### Performance (M-series, warm cache)

| Scan | Wall time | Peak RSS |
|---|---|---|
| Small fixture tree, big file skipped | 0.02 s | 45 MB |
| Same tree including the 29 MB text file | 3.3 s | 59 MB |
| 50 MB single-line file | 1.85 s | 59 MB |
| 4-commit git repo | 0.03 s | 44 MB |
| `stdin` startup | about 28 ms | — |

Each file is processed by a single thread at roughly 9–10 MB/s, with up to 40 files scanned at once.

## 2. From source (v8.30.1)

- **Network:** the only network code is the opt-in pprof server, `--diagnostics=http` → `http.ListenAndServe("localhost:6060")` (`cmd/diagnostics.go:142`). There's no HTTP client, update check, telemetry or credential validation anywhere in the tree. The only subprocess is `git`, launched by name from `PATH` (`sources/git.go:91,93,139,209,485`).
- **Disk writes:**
  - The report file. If `-r` isn't `-`, it also creates and deletes a probe file at that path (`cmd/root.go:352-356, 474`).
  - Diagnostics profiles, only when diagnostics are enabled (`cmd/diagnostics.go:59,152,191,215`).
  - **Temp copies of zip and 7z archives** that are read from non-seekable input (git blobs, stdin) when `--max-archive-depth ≥ 1` (`sources/file.go:94`). These copies can contain secrets.
  - There's no cache, and no baseline unless `-b` is passed.
- **Config precedence:** `-c` > `GITLEAKS_CONFIG` > `GITLEAKS_CONFIG_TOML` > `<target>/.gitleaks.toml` > built-in default (`cmd/root.go:145-191`). A fatal log on bad `GITLEAKS_CONFIG_TOML` includes its content (`:159`).
- **Ignore files:** `-i` defaults to `.` (cwd, `:90`). The target's `.gitleaksignore` is loaded unconditionally (`:317-321`).
- **Exit paths:**
  - Leaks found → `os.Exit(exitCode)`.
  - Scan error → exit 1, after writing the partial report (`:493-499`).
  - Unknown flag → exit 126 (`:226-229`).
  - `logging.Fatal` → exit 1.
- **Redaction:** `Finding.Redact` uses `strings.ReplaceAll` of `Secret` on `Line` and `Match` only (`report/finding.go:78-86`), applied in `filter` (`detect/utils.go:158-160`). `Message`, `Author` and `Email` are never touched. The SARIF `snippet.text` is `Secret` (`report/sarif.go:127`) and the SARIF `commitMessage` is `Message` (`:97`).
- **Secret-bearing log calls:**
  - `detect/detect.go:512, 549, 873` (trace)
  - `:720`, which runs after redaction, so debug output there is redacted
  - `detect/codec/decoder.go:96` (debug)
- **Fingerprint** = `[commit:]file:rule:startLine` (`detect/detect.go:712-717`).
- **Symlinks** (`sources/files.go:103-121`) are checked once at walk time. The later `os.Open` (`:155`) follows links, so a symlink swapped in between can escape the root: a TOCTOU gap. The sandbox has to be the real boundary.
- **Files skipped:**
  - Empty files, which also covers FIFOs and device files (`:87`)
  - Files over the size limit (`:93`)
  - Binary (`application/*` MIME) files (`sources/file.go:200`)
  - Default global allowlist paths, including any path that matches `gitleaks\.toml`, plus `node_modules`, lockfiles and `.git`
- **Resource behaviour:**
  - Files are read in 100 KB chunks plus up to 25 KB of look-ahead (`sources/file.go:21`, `sources/common.go:16`), so memory stays flat even for one huge line.
  - All findings are held in memory and written only when the scan ends; the report isn't streamed.
  - Archive extraction has no size or ratio cap, so zip bombs are a risk once depth is ≥ 1.
  - In `stdin` mode, the size cap only checks 100 KB fragments, so it's effectively unlimited.
  - Git mode runs `git log -p -U0 --full-history --all` across the whole history (`sources/git.go:93-94`). Use `--log-opts` (e.g. `--max-count`) to limit depth.
  - **`--timeout` bug:** errors from the per-file goroutines in `Files.Fragments` are never collected, so a cancelled context is lost (`sources/files.go:142-190`). This explains the silent partial result.
- **Config features:**
  - `[extend] useDefault=true` or `path=…`, nested up to 2 levels deep (`config/config.go:27, 244-258`), with `disabledRules`.
  - Allowlists can be global (`[[allowlists]]`) or per rule (`[[rules.allowlists]]`), matching on `paths`, `regexes` (with `regexTarget` = secret, match or line), `stopwords` or `commits`, with AND/OR conditions.
  - Each rule can set `entropy`, `keywords`, `secretGroup`, `path`, and composite `[[rules.required]]` rules.
- **Library vs CLI:**
  - Library: `github.com/zricethezav/gitleaks/v8/detect` exposes `NewDetector`, `DetectString/Bytes` and `DetectSource`. But it relies on process-global zerolog (stderr, `logging/log.go:13`) and global viper state.
  - Calling it from Swift would need cgo `c-archive` and would put the scanner in Franger's own address space.
  - **CLI subprocess is better:** it isolates crashes and memory, sandboxes cleanly and can be killed on a hard deadline.
- **Build and supply chain:**
  - `go.mod`: 16 direct and 58 indirect requirements, 144 modules in `go.sum`.
  - Release builds use goreleaser with `-tags gore2regex` (pulls in the wazero WASM runtime) and `-s -w`, but **no `-trimpath`**. The Dockerfile uses `CGO_ENABLED=0`.
  - Release assets ship only a `checksums.txt`: no signatures and no provenance attestation. The tag is lightweight and the commit is unsigned (GitHub API: `verified:false`).
  - So Franger has to build from pinned source itself.
- **Licence:** MIT ("Copyright (c) 2019 Zachary Rice"). Bundling a binary in a signed `.app` just needs the copyright and permission notice shipped, e.g. in Acknowledgements. Also ship the notices of every linked dependency (MIT/BSD/Apache-2.0 mix, e.g. cobra and afero are Apache-2.0), with any Apache NOTICE files. Generate these from the module graph (e.g. `go-licenses`) as part of the SBOM step (PLAN §7). Re-signing the binary with Franger's Developer ID is allowed.

## 3. Recommendation

### Build
Build the reviewed binary in Franger's ephemeral builder:

```
CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local \
go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1-franger.1" \
  -o gitleaks .
```

- Use a pinned Go toolchain and a reviewed `vendor/` folder.
- Use the stdlib regex engine (no `gore2regex` tag): fewer dependencies and no WASM runtime.
- **Carry one small patch:** remove the unconditional `<source>/.gitleaksignore` load (`cmd/root.go:317-321`). Optionally also remove the `<source>/.gitleaks.toml` fallback, and the `-v`/diagnostics code paths.
- Sign it with hardened runtime and the sandbox-inherit entitlements (`com.apple.security.app-sandbox` + `com.apple.security.inherit`). Verify its hash before each launch.

### Invocation
Launch with `Process`/`posix_spawn` and no shell, using:
- **cwd:** an empty, worker-private folder
- **environment:** exactly `PATH=/usr/bin:/bin`, `HOME=<empty dir>`, `TMPDIR=<worker tmp>`, `LANG=C`, with no `GITLEAKS_*` variables
- **deadline:** Franger's own hard wall-clock limit, killing the process when it expires

**Directories / files** (`<ROOT>` = `realpath` of an approved root):
```
gitleaks dir --config <bundle>/franger-gitleaks.toml --gitleaks-ignore-path <empty-dir> \
  --ignore-gitleaks-allow --redact --no-banner --no-color --log-level error \
  --report-format json --report-path - --exit-code 2 \
  --max-target-megabytes 10 --max-decode-depth 3 --max-archive-depth 0 <ROOT>
```

**Git history:** use the same flags (minus the dir-only ones), plus:
```
gitleaks git ... --platform none \
  "--log-opts=--no-textconv --no-ext-diff --full-history --all --diff-filter=tuxdb --max-count=<N>" <REPO>
```
Also set the env vars `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_TERMINAL_PROMPT=0`, and point `PATH` at a known `git`.

**Shell history, notes, exported vault files:** use `gitleaks stdin` with the same flags. Franger reads the files itself, with its own size cap, and maps paths. This avoids walking the tree, symlinks and `.gitleaksignore` altogether.

**Never pass:** `--follow-symlinks`, `-v`, `--diagnostics`, `--baseline-path`, `--report-template`, `--redact=<100`, or any log level below `error`.

### Franger must post-process
1. Treat stdout and stderr as hostile input:
   - Cap the bytes read.
   - Parse the JSON strictly against the v8.30.1 schema.
   - **Fail closed:** if any `Secret` ≠ `"REDACTED"`, throw away the whole report and record a scanner fault. Don't store it.
   - Never persist stderr verbatim. Keep only counts and known, sanitised messages.
2. Exit code handling:
   - 0 → clean
   - 2 → findings
   - anything else, or killed at Franger's deadline → **incomplete scan**, shown as such
   - Don't rely on `--timeout`.
3. **Drop** `Secret`, `Message`, `Author`, `Email`, `Link`, `Fingerprint`, `Entropy` (or reduce it to a low/med/high bucket) and `Description` (use Franger's own rule catalogue). Either drop `Match`, or keep only the key name before `REDACTED` (e.g. `API_SECRET=`), because `Match` can carry the user, host or other context.
4. **Keep** `RuleID`, `File` (stored relative to the approved root; `!` marks a path inside an archive), `SymlinkFile`, `StartLine`/`EndLine`, `Commit`, `Date` and `Tags` (e.g. `decoded:base64`).
5. **Fingerprint** = `HMAC-SHA256(local key, rootID ‖ relPath ‖ ruleID ‖ commit ‖ startLine)`, which is location-based (PLAN §4.3). With `--redact`, a fingerprint based on the secret's value can't be computed, and none should be. If value-based deduplication is wanted later, it needs a separate design (an in-worker HMAC before redaction, with no core dumps). Don't remove `--redact` to get it.
6. Add Franger rules for gaps in the default set: URL-embedded passwords, low-entropy `*_PASSWORD=` values (as low confidence), and commit messages (scan `git log --format=%B` through `stdin`).
7. Ship `franger-gitleaks.toml` (extending the default) as a signed, versioned resource. Review the rule diff on every Gitleaks upgrade.

### Open items for M1
- Check that `/usr/bin/git` (the CLT shim) works from an inherited sandbox, or decide whether to bundle `git`.
- Retest the `--timeout` and size limits in git mode.
- Test archive scanning with zip-bomb fixtures before allowing `--max-archive-depth > 0`.
- Add a CI regression test: the fixture suite plus the leak checker (raw, SHA-1, SHA-256 and suffix search over every output stream).
