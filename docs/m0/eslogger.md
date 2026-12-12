# M0 — eslogger spike

Spike: `spikes/eslogger`. Run `./run.sh [seconds]`. It needs sudo, and the terminal needs Full Disk Access.

## Design verified so far

- `/usr/bin/eslogger` carries `com.apple.developer.endpoint-security.client` and `com.apple.private.endpoint-security.embeddedclient`. That doesn't transfer to our code, but it means **the only privileged process can be Apple's signed binary**. The parser (`es-spike`) reads eslogger's JSON lines on stdin as the normal user. That matches PLAN §7: keep privileged code minimal.
- `eslogger --list-events` works without root. Subscribing needs root and Full Disk Access for the responsible process.
- Parser behaviour, tested with synthetic events:
  - Filters `open` events against sensitive-path rules in memory and prints redacted JSON lines (rule, path, time, process path, signing ID, team ID, pid, ppid, responsible pid, write flag).
  - Exec `args` are counted but never printed, because command lines can contain secrets (PLAN §3).
  - Detects dropped events from `seq_num` gaps per event type and `global_seq_num` gaps overall.
  - Counts parse failures, unknown event shapes, truncated paths and schema versions (`schema_version` and `version`) so schema drift is visible.
  - Ignores its own pid.
- ES reports resolved paths (`/private/tmp/...`, not `/tmp/...`). Rules must match canonical paths, and the UI should show the user's familiar path.
- `open.fflag` holds kernel FFLAGs (`FREAD=0x1`, `FWRITE=0x2`), not `O_*` flags.

## Results — live run, 60 s (2026-12-11, macOS 27.2.1, run from Terminal.app with FDA)

| Question | Result |
|---|---|
| Starts with sudo + FDA? Error without FDA? | Yes. Without FDA it fails cleanly: `Failed to create ES client: Not permitted to create an ES Client, responsible process needs TCC Full Disk Access authorization (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED)`. |
| Event volume | 527,217 events in 60 s (about 8,800/s average, including a read burst of 20k files). open=526,749, exec=468. |
| Dropped events | **None.** No `seq_num` or `global_seq_num` gaps. |
| eslogger cost | About 64% of one core on average during the run (60–85% at the burst peak), RSS ~15 MB. Parser CPU not yet measured. Idle baseline still to do. |
| Simulated accesses (cat, head, cp, python3) | **All 4 detected**, with correct signing IDs (`com.apple.cat`, `com.apple.head`, `com.apple.cp`, `com.apple.python3`). |
| Process identity fields | signing_id, team_id, cdhash, platform_binary, pid, ppid and responsible_pid are all present. |
| Schema | `schema_version=1`, `version=11`. Zero parse failures, unknown shapes or truncated paths. |
| Parser exit | The run ended on `--duration`. eslogger also exited; `run.sh` runs `pkill` as a fallback anyway. |

### Real-world matches (18 in 60 s, all benign)

| Who | What | Lesson for rules |
|---|---|---|
| Spotlight (`com.apple.mds`, `mdworker_shared`) | Bitwarden vault, Chrome `Local State` | Platform indexers need an allowlist keyed on signing ID **and** `platform_binary`, never on path. |
| Intego ES client (`com.intego.avsdk.EndpointSecurityService`, team `TCG22P5KE4`) | Bitwarden vault, Safari cookies, our `cp` copy | Other security tools scan files on write. Allowlist them by team ID, and show them as "known security software". |
| Bitwarden (`com.bitwarden.desktop`) | Its own vault | An app opening its own store is expected: map each asset to its owning team ID. |
| Microsoft OneNote, `/usr/bin/security` | `login.keychain-db` | Opening the keychain file directly is normal for Keychain API users. Keychain-file rules will be noisy and need careful scoping. |

### Findings

- **`responsible_pid` gives attribution.** The `security` call traced to the Herdr Core server (pid 947), not to a terminal window. The UI should show "launched from X" using the responsible process.
- **eslogger is a firehose.** It has no path filter, so every open on the system is serialised to JSON and then discarded by the parser. Most of the ~64% CPU is spent on events we throw away. The native ES client (M6) can use inverted path muting (`es_mute_path` + `es_invert_muting`) to receive only target paths. This is the strongest performance argument for moving to native ES.
- **`cp` copies with `clonefile`.** The destination copy produced no `open` event from `cp`, only the source open (Intego's later scan revealed the copy). Monitoring must also subscribe to `clone`, `copyfile`, `rename` and `create` to follow copies of credential files.
- **Rule order matters.** The `.env` reads matched `dotenv` before `watch:`. Production rules need explicit priority, or should record every matching rule.
- **FDA follows the responsible process** (see the error above). A Franger monitor launched from any terminal inherits that terminal's TCC identity. The production monitor must be a launchd-started helper with its own FDA grant (`SMAppService`).

### Still to measure

- [ ] Idle baseline (no burst) for eslogger CPU, and es-spike CPU and memory.
- [ ] Add `clone`, `copyfile`, `rename`, `create`, `close` (modified) subscriptions and re-run the simulation.

## Known limitations (from PLAN §5.5, unchanged)

eslogger only notifies; it can't block. It's a diagnostic CLI whose JSON can change between macOS releases, which is why the parser tracks schema versions. File-open events don't prove that a secret was read or exfiltrated.
