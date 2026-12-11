# M0 — eslogger spike

Spike: `spikes/eslogger`. Run `./run.sh [seconds]`. It needs sudo, and the terminal needs Full Disk Access.

## Design verified so far

- `/usr/bin/eslogger` carries `com.apple.developer.endpoint-security.client` and `com.apple.private.endpoint-security.embeddedclient`. That doesn't transfer to our code, but it means **the only privileged process can be Apple's signed binary**. The parser (`es-spike`) reads eslogger's JSON lines on stdin as the normal user. That matches PLAN §6: keep privileged code minimal.
- `eslogger --list-events` works without root. Subscribing needs root and Full Disk Access for the responsible process.
- Parser behaviour, tested with synthetic events:
  - Filters `open` events against sensitive-path rules in memory and prints redacted JSON lines (rule, path, time, process path, signing ID, team ID, pid, ppid, responsible pid, write flag).
  - Exec `args` are counted but never printed, because command lines can contain secrets (PLAN §3).
  - Detects dropped events from `seq_num` gaps per event type and `global_seq_num` gaps overall.
  - Counts parse failures, unknown event shapes, truncated paths and schema versions (`schema_version` and `version`) so schema drift is visible.
  - Ignores its own pid.
- ES reports resolved paths (`/private/tmp/...`, not `/tmp/...`). Rules must match canonical paths, and the UI should show the user's familiar path.
- `open.fflag` holds kernel FFLAGs (`FREAD=0x1`, `FWRITE=0x2`), not `O_*` flags.

## To measure (run `./run.sh 60`, then fill in)

| Question | Result |
|---|---|
| Starts with sudo + FDA? Error text without FDA? | |
| Event rate at idle, and during the 20k-file read burst | |
| Dropped events (seq gaps) during the burst | |
| eslogger CPU % and RSS during the burst | |
| Did all four simulated accesses match (cat, head, cp, python3)? | |
| Process identity fields present (signing_id, team_id, cdhash, responsible pid)? | |
| Schema / version numbers reported | |
| Behaviour when the parser exits (does eslogger exit on SIGPIPE?) | |

## Known limitations (from PLAN §4.5, unchanged)

eslogger only notifies; it can't block. It's a diagnostic CLI whose JSON can change between macOS releases, which is why the parser tracks schema versions. File-open events don't prove that a secret was read or exfiltrated.
