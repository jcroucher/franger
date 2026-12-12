# M4: credential-access monitoring

Status: built, tested on synthetic eslogger output, and checked live on 12 Dec 2026 (all 8 checks pass; see "Live run" below). Running it needs sudo and Full Disk Access, so the user starts it (see "What you need to run").

## What it does

Franger watches which programs open credential files: SSH keys, cloud credentials, Kubernetes/Docker config, package and Git tokens, `.env` and `.env.keys` files, keychain files, browser password and cookie stores, password-manager vaults, Franger's own key store, and the env files Franger protects. It turns those opens into incidents, and records each access with its provenance: the program, its signature, its process ids and the app that launched it.

```
sudo /usr/bin/eslogger open exec create rename unlink clone copyfile --format json | frangerctl monitor --stdin
```

- **Only Apple's signed `eslogger` runs as root.** `frangerctl monitor` reads its output as you, and refuses to run as root, because files in your data folder must stay yours.
- The Live Monitor screen in the app reads the same database. The app never creates or changes that database.

## Design (`app/Sources/FrangerMonitor`)

| Piece | What it does |
|---|---|
| `EventProvider` | A backend-independent source of normalised `AccessEvent`s. `EsloggerProvider` reads NDJSON from a file descriptor (stdin or a saved capture). The native Endpoint Security client (M6) will be a second provider. |
| `EsloggerParser` | eslogger has no path filter, so it reports every open on the Mac (M0 measured ~8,800 events/s). For `open` and `close`, the parser pulls the `"path"` strings and sequence numbers straight out of the raw bytes, using memmem/memchr. It decodes the full JSON only when a path could be sensitive. Every 1,000th line is decoded anyway, so schema and shape drift still show up. Anything the byte scanner can't read safely, such as unexpected escapes or a missing path, goes to the full decoder. |
| Health | Lines, rate, counts per event type, dropped events (gaps in `seq_num` per type and in `global_seq_num`), schema/version drift against the verified `schema 1 / version 11`, unrecognised shapes per type, parse failures, truncated paths, Franger's own events (ignored by pid), and exec events with arguments (counted only, never read further). |
| `RuleSet` | Asset rules with an **explicit priority**. **Every** matching rule is recorded, and the highest-priority one sets the category. Rules match the canonical paths the kernel reports (`/private/tmp/...`); the UI shows the familiar form (`/tmp/...`, `~/...`). A cheap gate skips paths outside home, the data folder and watched folders unless the file name is `.env*` or `.kdbx`. |
| `TrustPolicy` | Expected accessors are keyed on **code-signing identity, never on path**: <ul><li>Platform indexers (Spotlight, Time Machine, Quick Look): Apple signing ID **and** platform binary. The same signing ID on an ad-hoc binary is not trusted, and a test covers this.</li><li>Known security and backup software, by team ID.</li><li>Owner apps, by team ID per asset category. Owners never cover other categories or Franger's key store.</li></ul>Team IDs were checked with `codesign -dv` on the development Mac: Intego `TCG22P5KE4`, Backblaze `G4K4BQ7S8J`, Bitwarden `LTZ2PFU5D6`, Google Chrome `EQHXZ8M8AV`. Apps that aren't installed there (1Password, Firefox, Brave) have no owner entry rather than a guessed one. |
| `MonitorEngine` | Correlation, baseline and exclusions; memory is bounded (see below). |
| `MonitorStore` | `monitor.sqlite` in the data folder (`FRANGER_DATA_DIR` overrides it). Same care as the history database: 0700 folder, 0600 file, opened by real path with `SQLITE_OPEN_NOFOLLOW`. Uses WAL so the app can read while the monitor writes, and the app's connection is `query_only`. Accesses are kept for 30 days, up to 200,000 rows. |

### Incidents

| Kind | When | Severity |
|---|---|---|
| Unsigned program | A program with no developer team and not part of macOS opens a credential store (anything but plain `.env`) | High for SSH keys, `.env.keys` and Franger's store; Medium otherwise |
| One program, several kinds | One process opens 2 or more kinds of credential store within 120 s | High |
| One parent, several kinds | Sibling processes under one parent open 3 or more kinds, or 2 if any of them is unsigned | Medium |
| Copied or moved | `clone` or `copyfile` (High) or `rename` (Medium) of a credential file. The destination is recorded. | High / Medium |
| Franger's key store | Anything but Franger opens it. Apple indexers and known security software are allowed. | High |
| New accessor | After learning (7 days by default), a program opens a kind of credential for the first time | Medium, or Low for plain `.env` |
| Binary changed | Same signer, different cdhash, for a known accessor of a credential store (usually an update) | Low |

**Why not group by the responsible process:** for anything typed in a terminal, the responsible process is the terminal app. Grouping by it would tie a whole working session together, so `git push` in one tab and `aws …` in another would look like an attack. A test (`sameTerminalDifferentShellsDoNotCorrelate`) keeps it that way.

**What the signature tells you:** a valid signature says who built a program, not that it is safe. Apple-signed tools (`cat`, `cp`, `python3`) still raise copy, multi-kind and key-store incidents, and the provenance panel says so.

Repeats are folded in two places:
- **Accesses:** the same process, file and event kind within 5 s is recorded once (browsers reopen cookie databases constantly).
- **Incidents:** a repeat within 10 minutes increases the existing incident's count, and its title and kinds are updated as it grows.

### Baseline (PLAN §5.4)

- Learned pairs are `(accessor identity, asset category)`, each with first-seen and last-seen times, a count and the last cdhash.
- The accessor identity is `apple:<signing id>`, `team:<team>:<signing id>`, or for unsigned code `binary:<path>#<cdhash>`, which pins the exact binary.
- Learning starts on the first run.
- Exclusions (`frangerctl monitor exclude ACCESSOR [--category C] --days N`) always expire, after 365 days at most. Excluded programs are still recorded; only their alerts are silenced.

### Resource limits

| | Measured | Budget (test) |
|---|---|---|
| Parser + rules + engine, release build | **~141,000 lines/s** (500k synthetic ~1.7 KB lines; most under `~`, opened by a program that also lives under `~`) | > 50,000/s |
| Same, debug build | ~50,000 lines/s | > 25,000/s |
| Memory growth over 500k lines | 4–24 MB | < 64 MB |

At the M0 average of 8,800 events/s that is about 13% of one core for Franger. eslogger itself took about 64% of a core in M0, and remains the main cost (see Limitations). Engine state is capped:
- 2,048 correlation groups of 64 entries;
- 8,192 recent-repeat keys and pid→name entries.

## Safety properties

- **No command lines.** Exec arguments are never read beyond being counted. A test pipes `--token=sk_live_FAKE…` through and checks that the string isn't anywhere in the database or its WAL.
- **No file contents.** eslogger never provides them, and Franger never opens the files it reports.
- **No privileges of its own.** It refuses to run as root, and only eslogger is started with sudo. `--stdin` refuses a terminal: it must be a pipe.
- **Fails visibly.** A run that ends with no events is recorded as failed ("needs sudo and Full Disk Access"). Health is saved every second; if it stops updating for 20 s, the app shows "stopped unexpectedly". Drops, drift, unknown shapes, parse failures and truncated paths are listed under "What the monitor can see".
- **Standing limits are always shown:**
  - it only notifies;
  - Keychain API reads, memory reads and the network aren't visible;
  - an open is not proof of theft;
  - Full Disk Access follows the terminal.
- **No notifications yet.** The sidebar shows a badge with the number of medium and high incidents in the last 24 hours. macOS notifications from an ad-hoc signed app would raise a permission prompt that couldn't be tested here, so they are deferred to the signed build (M5).

## How it was tested (no sudo, no real files)

- `swift test` (FrangerMonitorTests: 5 suites, 23 tests, all passing; the existing 46 tests still pass). Synthetic eslogger lines are shaped like the M0 capture: schema 1/version 11, process audit tokens, stat blocks, `\/`-escaped paths. Spaced JSON is tested too. The tests cover:
  - rule priority;
  - identity-based trust;
  - provenance, including "launched from" via exec;
  - the cheap path skip;
  - drop detection, schema drift, unknown shapes, garbage and cut-off lines;
  - redaction of exec arguments;
  - ignoring Franger's own pid;
  - lines longer than the read buffer;
  - every incident kind, plus the terminal false-positive case;
  - repeat folding and incident de-duplication in the database;
  - baseline learning followed by a new-accessor report;
  - exclusions and their expiry;
  - throughput and memory.
- `frangerctl monitor replay` on a 2,012-line synthetic capture in the scratchpad (`FRANGER_DATA_DIR` in the scratchpad, simulated home via `--sim-home`):
  - all simulated accesses were recorded;
  - Spotlight's and Intego's accesses were classed as expected;
  - incidents were raised for the unsigned reader, for one program reading two kinds of credential, for the `cp` clone, the `ditto` copyfile and the `mv` of `.env.keys`, for `python3` opening the key store, and for the parent group;
  - the fake token in the exec arguments was not in the database.
- App snapshot of Live Monitor on that data.

## What you need to run (live)

From a terminal app that has Full Disk Access:

```
app/scripts/monitor/live-check.sh        # 45 s; asks for sudo once
```

The script:
- creates fake credential files under `/private/tmp/franger-sim-m4` (the database lives there too, nothing in your real data folder);
- builds a small ad-hoc signed reader;
- runs `sudo eslogger … | frangerctl monitor --stdin`, then reads, copies (`cp` clone, `ditto`) and moves the fake files;
- stops only its own eslogger, through a pid file;
- prints PASS/FAIL checks and the peak CPU and memory of eslogger and frangerctl.

It answers what synthetic tests can't:
1. whether `clone`, `copyfile` and `rename` have the field layout Franger expects. If not, they show up as "unexpected layout" under coverage rather than silently;
2. whether eslogger escapes `/`;
3. real CPU use with the larger subscription;
4. whether anything is dropped.

Your real `~/.ssh` and similar files are monitored too during the run. Accesses there are reported only to the throwaway database.

## Limitations

- **eslogger is a firehose.** It serialises every open on the Mac. Most of its ~64% CPU goes on events that Franger then discards. Adding `close`, `create` and similar makes this worse. The native ES client (M6) can mute everything but target paths (`es_mute_path` with inverted muting); `RuleSet.isInteresting` is already the predicate it would use.
- **Notification only.** eslogger can't block. Blocking needs the Endpoint Security entitlement (M6).
- **Full Disk Access follows the responsible process.** Run from a terminal, the monitor depends on that terminal's permission, and it stops when the terminal does. The production design is a launchd helper (`SMAppService`) with its own FDA grant, which needs a signed build (M5/M6).
- **Unverified event layouts.** Only `copyfile` is still unconfirmed: it was subscribed in the live run but never fired. The others are confirmed (see Live run).
- **Owner allowlists are minimal.** They cover only apps verified on the development Mac. Other browsers and password managers will show their own store accesses as unexpected until their team IDs are added.
- **Responsible-process names** come from exec events seen during the run, or from a live `proc_pidpath` lookup. In a replay, or for processes started before the monitor, the name may be missing.
- **Learning trusts what's already there.** If something malicious runs during the learning week, it becomes part of the baseline. The other incident kinds are not affected by learning.

## Live run (2026-12-12)

`scripts/monitor/live-check.sh`, 45 s on the development Mac, eslogger subscribed to `open exec close create rename unlink clone copyfile`.

- **Events:** about 11,000/s handled, of which `open` 243k and `close` 251k (half the stream), then `create` 604, `unlink` 460, `exec` 379, `rename` 209, `clone` 30. `copyfile` 0. No drops, no parse failures, no unknown shapes, schema 1 / version 11.
- **Shapes confirmed:** `clone` (ditto copy, with source and target), `rename` (mv, with destination), `create`, `unlink`.
- **`cp` makes no clone event.** On this macOS it reads the source and creates the target, so the run saw an open of the SSH key and nothing more. The engine now reports a *possible copy* when a create follows the same process's credential read within 2 s.
- **Too slow, fixed.** The monitor ran at ~95% of a core and peaked at 175 MB. (The 10-second progress lines showed "0 sensitive" until the end, which first looked like a 30 s lag. It was a display bug: those lines didn't read the engine's counters. Fixed.) Causes:
  - every path under the home folder, including the process's own executable path, ran all 37 rules, several of which bridged to NSString;
  - the bridged strings were autoreleased and never drained in the CLI's read loop.

  Fixes:
  - each rule now has its own byte-prefix gate;
  - only paths in the event body are scanned;
  - the read loop drains an autorelease pool per chunk;
  - `close` is no longer subscribed, which halves the stream for both eslogger and Franger.

  The realistic benchmark went from 43k to 141k lines/s.
- **eslogger** itself peaked at 83% of a core with `close`. Expect that to roughly halve without it. Only a native ES client (M6) fixes the rest.
- **Real finding on the Mac:** an ad-hoc-signed "Google Chrome for Testing" (Puppeteer's download, started by an agent terminal) opened the login keychain file. That is expected for a browser, but it is unsigned, so it is reported. `frangerctl monitor exclude` with its accessor silences it.

Rerun after the fixes (same day, without `close`): all 8 checks pass. ~9,000 events/s, no drops. Franger peaked at 47% of a core and 14 MB (was ~95% and 175 MB). eslogger peaked at 92% of a core. It is now the main cost, and only a native ES client (M6) fixes that.
