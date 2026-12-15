# M5 security review: privileged boundaries (first pass)

**Date:** 14 Dec 2026.
**Reviewer:** an independent review agent. It read the code without the author's conclusions; read-only, no
privileged execution.
**Scope:**
- the root ES host;
- Franger's SSH agent;
- secrets custody and the launcher;
- the SSH file fixes;
- the broker core;
- update checks;
- the build and vendoring scripts.

**Threat model:** same-user malware, a hostile server or Git host, a tampered download, and a local attacker
trying to reach root.

Automated reviews of each commit found further prompt and scope issues in the broker and agent. They're
included below.

This is **not** the independent review the M5 exit criteria require. That still has to be done by a person
or firm outside the project before the first signed release.

## Findings and status

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | **Broker launch grants.**<br>• They didn't cover arguments, working folder or environment, so `node -e …` or `NODE_OPTIONS` could reuse a grant for `node app.js`.<br>• Session grants were usable by any process running the same signed program.<br>• The program wasn't re-checked at redeem. | **Fixed.**<br>• The action covers argv, cwd and passed-through setting names.<br>• Session grants bind to the caller's parent process (pid and start time).<br>• The challenge covers the session length.<br>• Redeem hashes the program again through an `O_NOFOLLOW` descriptor checked with `fstat`.<br>• Still to do in the launcher: hash through the descriptor it spawns from, or bind to a cdhash the kernel enforces (`docs/m5/broker.md`). |
| 2 | Medium | **Key rotation login test.** It typed the new key's passphrase in answer to any "Enter passphrase" text, so a hostile server or banner could collect it. | **Fixed.**<br>• The key is loaded into a private throwaway agent by `ssh-add`.<br>• `ssh -n` uses that agent.<br>• Any passphrase prompt during the connection stops the test.<br>• Tested with a forged prompt. |
| 3 | Medium | **Approval prompts.** They showed attacker-chosen program names unescaped, so names could push real text out of view. Unverified programs could flood prompts. | **Fixed.**<br>• Names are cleaned and capped.<br>• Prompts lead with verified or UNVERIFIED and the key.<br>• An unverified program is paused for 30 s after a denial. |
| 4 | Medium | **Developer-mode root install.** It copied a user-writable `franger-es`; a swap before `sudo` would install the attacker's binary as root. | **Mitigated.**<br>• The command stages a root-owned copy, checks it against the cdhash Franger saw when showing the command, then moves it into place.<br>• A swap before Franger looked is still pinned instead; the docs say to build and install straight away.<br>• The release uses a system extension installed by macOS. |
| 5 | Medium | **SSH approval windows** covered any use by the same program (any host, any purpose). | **Fixed.**<br>• Windows are per server host key, or per file-signature namespace.<br>• Logins without a session binding, and unrecognised data, get no window. |
| 6 | Low | **Server-limited keys** accepted a binding whose host signature couldn't be verified. | **Fixed:** they need a verified host signature. |
| 7 | Low | **Stale-work cleanup** could zero another file through a hard link. | **Fixed:** files are zeroed only when they have a single link, are owned by the user, and are the same inode; otherwise they're just unlinked. |
| 8 | Low | **Build:**<br>• Homebrew libraries could reach a release.<br>• `frangerctl` had no hardened runtime.<br>• `go-notices` unpacked an unverified zip. | **Fixed.**<br>• `--ship` refuses the Homebrew fallback.<br>• `frangerctl` runs with the hardened runtime (checked: `DYLD_INSERT_LIBRARIES` is ignored). Ad-hoc builds disable library validation only; Developer ID builds won't.<br>• Zips with links are refused before unpacking. |
| 9 | Low | **Update thresholds** counted key ids, not distinct keys. | **Fixed.** |
| 9 | Low | **The remote-signing companion** accepted a login with no session binding. | **Fixed:** it refuses. |
| 9 | Low | **Agent socket:** malware can hold all 16 connections or queue prompts, so the agent stops answering. | **Accepted.** Same-user malware can already deny service in many ways. Signatures aren't affected (fail closed). Revisit with the broker's XPC service. |
| — | Medium | **Broker prompts:** truncated lists, look-alike Unicode, and details out of view. | **Fixed.**<br>• Requests that can't be shown plainly are refused.<br>• Paths must be canonical.<br>• Names are identifiers.<br>• Arguments are capped at 2 KB and the full request at 4 KB.<br>• The system Touch ID dialog, which cuts long text short, gets one line (at most 200 characters) built from capped parts, so it never needs cutting. It starts with UNVERIFIED (when it applies) and the scope, then the program's file name, who could have put it there, decided from the volume and ownership rather than the path's text ("macOS, read-only" only on the sealed system volume itself, the read-only root file system at "/", so a disk image you mounted doesn't count; volumes you mounted, network volumes and volumes that ignore ownership count as "replaceable by you"; "replaceable by you" when the file or any folder above it is yours or writable by you; otherwise "admin-installed"), the start of its hash, the argument and secret counts, and the project name.<br>• The broker asks for confirmation of the full request in Franger's own window first (`Authenticator.confirm`). It asks for the factor only if that's confirmed. The window itself comes with the broker's XPC service. |

## Known limits (documented, not findings)

Same-user malware can do the following until the signed release moves state into the keychain, under
Franger's access group:
- edit the agent's policy file, the lockdown flag, logs and baselines;
- use a "Franger asks" Secure Enclave handle on this Mac.

"Touch ID every use" keys are enforced by the Secure Enclave and aren't affected.

## Still to review

- The broker's XPC service.
- The update fetcher and installer.
- The system extension packaging.
- The FIDO2 path through libfido2.
- An independent review of all of it by a person or firm outside the project, before any signed release.
