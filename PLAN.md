# macOS Security Centre — Project Plan. Project name: Franger

**Status:** Proposed architecture and implementation roadmap  
**Initial audience:** Developers and technical professionals  
**Principle:** Local-first, secure by default, minimal setup, transparent dependencies.

## 1. Vision

Build a unified native macOS security application that discovers risks, protects development credentials, audits system security and monitors suspicious behaviour. Integrate carefully selected open-source components rather than reimplementing established security mechanisms. Add a coherent UI, policy engine, remediation workflows and hardware-backed approval for sensitive actions.

The application complements existing antivirus products such as Intego ONE; it is not initially an antivirus replacement. It should explain what is exposed, what changed, which process accessed a sensitive asset and what the user can do about it.

## 2. Goals and non-goals

- One installation and a guided onboarding flow, without requiring users to configure multiple CLI tools.
- Discover development projects, plaintext environment files, insecure secrets and risky system settings.
- Encrypt environment files and inject secrets into applications at launch without writing decrypted files to disk.
- Support configurable authentication requirements, including YubiKey, before sensitive operations.
- Observe suspicious credential-file access and correlate related security events.
- Keep findings and secrets local by default; never upload them without explicit informed consent.
- Provide actionable findings, clear evidence, reversible changes where possible and explicit coverage limitations.
- Avoid arbitrary third-party plugins, dynamic installation scripts and unreviewed upstream updates.
- Initially exclude signature-based antivirus, enterprise fleet management, automatic credential rotation and claims of complete infostealer prevention.

## 3. Threat model

| Threat | Intended mitigation | Residual risk |
|---|---|---|
| Infostealer copies files | Encrypt secrets; credential inventory; safe installs; monitor and (with native ES) block sensitive file opens (§4.8) | Secrets already exposed in memory or elsewhere may still be stolen |
| Malicious package phishes the login password to unlock the Keychain | Detect and block fake password dialogs, `security`/`dscl` abuse and Keychain file copies (§4.8) | A password typed into an unblocked dialog unlocks the Keychain file |
| Malicious dependency or coding agent reads project files | Encrypted files, scoped approvals, monitoring | Code executing within an authorised application can read its injected secrets |
| Compromised user-level process requests credentials | Authenticated broker, project-scoped policy, hardware approval | Same-user compromise may abuse approved workflows or manipulate project code |
| Supply-chain compromise of our application | Curated components, reviewed builds, signed releases, least privilege | Review and signing cannot guarantee absence of malicious code |
| Accidental disclosure | Secret scanning, Git history checks, redaction | Detection is probabilistic; external copies may persist |
| Root/kernel compromise | Minimise privileged code and preserve macOS protections | Not a reliable security boundary against a fully compromised OS |
| Malicious or compromised update | Signed metadata, protected signing keys, rollback protection | Compromise of trusted release infrastructure remains a risk |

Treat paths, filenames, process arguments, scanner output and repository contents as untrusted inputs. Never execute commands found in scanned content. Do not claim that a file-open event proves a secret was read or exfiltrated.

## 4. Product modules

### 4.1 Overview and findings

Dashboard showing exposed secrets, protected projects, recent security changes, monitoring health and findings grouped by severity and confidence. Each finding includes evidence, affected asset, why it matters, recommended action, first/last seen and coverage limitations. Support acknowledgement, scoped suppression with expiry, and local redacted export. Avoid a misleading universal security score.

### 4.2 Project discovery and encrypted environment files

Use Dotenvx as the initial candidate, subject to source, dependency, licence and integration review. Discover Git repositories and common framework manifests within user-approved roots. Inventory `.env`, environment variants and related files; distinguish examples from files containing actual secrets.

**Protection workflow:**

1. Detect framework and existing environment loading behaviour; show proposed changes.
2. Inventory plaintext copies, Git tracking, ignore rules and possible historical exposure.
3. Obtain approval according to project policy.
4. Encrypt using the reviewed component; use a unique project/environment key where supported.
5. Store keys through an approved Keychain/broker integration; do not retain a plaintext `.env.keys` file. Verify actual upstream key-store capabilities before committing to an integration.
6. Configure launch commands explicitly, preserving original configuration and obtaining approval before editing project files.
7. Verify a controlled launch or validation without printing values; report unresolved compatibility issues.
8. Remove temporary plaintext material where feasible; warn that APFS snapshots, backups and historical commits may retain copies. Recommend rotation when prior exposure is plausible.
9. Monitor for new plaintext environment files and encryption regressions.

Example launch interface (proposed, not implemented):

```sh
securityctl run --project client-portal -- npm run dev
securityctl run --project rails-api -- bin/rails server
securityctl run --project wordpress -- docker compose up
```

The launcher injects the minimum necessary variables into the child environment, never the user's global shell environment. Compatibility adapters must test Rails, Laravel, Next.js, Node, Docker Compose and background workers individually; container configuration and framework-specific loaders may need special handling. Do not assume arbitrary applications can transparently consume encrypted files.

Support project/environment selection, variable-name inventory, controlled secret editing, key recovery, launch presets and migration preview. Never expose secret values in logs or routine UI. Preserve existing file permissions and use atomic writes. Do not silently modify source, history or production deployment configuration.

### 4.3 Secret discovery

Use a reviewed Gitleaks build as a candidate detection component, with custom local rules for developer workflows. Scan approved roots, shell history, configuration files, Git history, exported vault files, notes, logs, IDE history, AI agent configuration and supported documents. Start with text files; add archive/document parsers only with resource limits and sandboxing.

Use format signatures, context and entropy; classify by confidence and location. Ignore known placeholders and allow user-defined exclusions. Scan incrementally, bound file size and runtime, and avoid following symlinks outside authorised roots. Do not validate credentials by transmitting them to remote services by default.

Store only redacted evidence, location, rule ID, timestamps and confidence. If deduplication needs a fingerprint, use a locally keyed HMAC rather than an unsalted hash of a potentially low-entropy password. Configure scanners to redact output and test that raw values never reach logs or crash reports.

### 4.4 System security audit

Prefer native macOS interfaces and small purpose-built checks; evaluate osquery only where it reduces complexity and has acceptable privileges/dependencies.

- FileVault, SIP, Gatekeeper, OS update status and firewall settings.
- LaunchAgents, LaunchDaemons, login/background items, cron and other persistence locations.
- Application signing, quarantine, provenance and unexpected executable changes.
- Full Disk Access, Accessibility, Screen Recording and other TCC permissions where visibility is supported; mark unavailable checks as unknown, not safe.
- Browser extensions, trusted root certificates, proxies, DNS, VPN and sharing settings.
- Listening services, exposed development databases and sensitive file permissions.
- Homebrew and development dependency vulnerabilities, using OSV or appropriate advisory sources in a later module.
- AI agents, MCP configurations and overly broad access settings where discoverable.

Use read-only checks by default. Remediation requires explicit review and appropriate policy approval; never disable security controls merely to make monitoring work.

### 4.5 Real-time credential access monitoring

Define a backend-independent `EventProvider` interface. Initial development uses Apple's existing `/usr/bin/eslogger`, with root and Full Disk Access as required. The native Endpoint Security backend is the production target, subject to Apple's restricted entitlement approval.

```sh
codesign -d --entitlements - /usr/bin/eslogger
sudo /usr/bin/eslogger --list-events
sudo /usr/bin/eslogger open exec
```

The existing Mac has already returned `com.apple.developer.endpoint-security.client` for Apple's signed eslogger. This does not confer that entitlement on our own application. Keep SIP enabled on the primary workstation. Use a disposable macOS VM for any testing requiring reduced protections.

Monitor access to browser login/cookie stores, Keychain files, `.env` files, SSH keys, cloud credentials, Kubernetes/Docker configuration, password manager storage and other configured sensitive assets. Capture process identity, signing/team identity where available, ancestry, file path, event type and timestamps. Filter in memory and persist only relevant redacted events.

Correlate events into incidents, e.g. an unfamiliar process opening multiple unrelated credential stores. Distinguish normal access from unusual behaviour using context and scoped allowlists. Do not treat a valid signature as proof of safety. Network correlation is a later feature.

**Limitations:** eslogger is a diagnostic CLI, not a stable production integration API. It provides notifications, not pre-operation authorisation. Measure overhead, schema changes, dropped events, permission failures and restart behaviour. Native Endpoint Security can support authorisation for supported operations, but neither backend guarantees visibility into every individual Keychain Services request, every memory read or every exfiltration. Show monitoring health and coverage gaps prominently.

### 4.6 Baseline and change detection

Build snapshots of security settings, installed applications, persistence mechanisms, selected permissions and protected project state. Compare changes over time, distinguish first observation from actual change time and present grouped findings. Support daily/weekly local summaries, manual rescans and expiring exclusions.

### 4.7 Protected files and folders

Let the user pick any file or folder ("Encrypt with Franger": in the app, a Finder action or `frangerctl protect-file PATH`). From then on, it's encrypted at rest; the apps that use it keep working unchanged; and every access is checked by Franger. This extends §4.2 from env files to any file, and needs the native Endpoint Security extension (M6).

**Storage: Apple's encryption, Franger's keys.** Protected data lives in encrypted APFS disk images (AES-256), one per policy (Touch ID, YubiKey, either, both). Each image's password is a random key wrapped by Franger's key store, so §5's factors control access. Apps see a normal APFS filesystem: SQLite, `mmap`, locks and atomic saves work. No custom filesystem: an FSKit filesystem would add decryption in our own code but no protection the gatekeeper doesn't already give, at much higher compatibility risk.

**Two modes, chosen per item:**

- **File:** the file moves into the vault (copied, verified by hash, then the original removed). A symlink is left at its old path. It suits files that apps edit in place: config files, keys and most data files.
- **Folder:** the vault is mounted directly on the folder (e.g. an app's `Application Support` folder). It's needed for apps that save by writing a temp file and renaming it over the original: with file mode, that rename replaces the symlink with plaintext outside the vault. When Franger sees this on a protected file, it moves the new file straight back into the vault (plaintext is on disk for milliseconds) and recommends switching to folder mode.

**Gatekeeper (Endpoint Security system extension), deny by default on vault paths:**

- AUTH open, clone, copyfile, rename, unlink, link, truncate and readdir on vault paths: allowed only for approved processes. Answers are not cached.
- Callers are identified by audit token and code signature: Team ID plus signing ID, or CDHash for unsigned tools. Never by PID, name or path.
- Approval belongs to one running process instance and ends when it exits. An item's allowed apps list makes approval automatic ("Always") or one-off ("Just this time").
- Deny `get_task` and similar access to approved processes from others, so an approval can't be hijacked through them. Deny raw reads of the mounted image's device node, which exposes decrypted blocks.
- Before approving, check the hardened runtime and the absence of `get-task-allow`, `disable-library-validation` and `allow-dyld-environment-variables`; otherwise refuse, or label the approval as weak. Interpreters (`python3`, `node`) are pinned together with the script and labelled weaker (§5.3).
- When locked: an allowed app's launch (AUTH exec) or first access triggers the unlock prompt. Creating files at a locked path is denied, so an app can't start against an empty folder and write fresh plaintext.
- If the ES response deadline runs out while a prompt is showing, deny and notify "Approved: open it again". Measure deadlines in the spike.

**Protected-items list** (path, mode, vault location, policy, allowed apps, added/last used, blocked attempts):

- It is the gatekeeper's policy, so it lives where only the system extension can write (root-owned).
- It is signed with a key from Franger's key store, and ES denies other writers.
- Every change (add, restore, allow or remove an app, change policy) needs approval through Franger's trusted UI, with the item's factors.

**Lifecycle:**

- Encrypting: pre-flight checks (not open in any app; local APFS; not a system path; not already protected; warn for iCloud-synced or git-tracked files).
- Locking: the vault unmounts when the last approved process exits, on screen lock, on sleep or after an idle timeout.
- Restore: approve, copy back, remove the symlink or mount, deregister.

**Limits to state plainly:**

- Old plaintext may remain in free space (require FileVault, which the System Audit already checks) and in Time Machine snapshots and backups (warn; offer to delete local snapshots with admin approval).
- An approved app can do what it likes with the data. A process with admin/root access can eventually subvert it. An approved process can pass an open file descriptor on.
- A few apps refuse to follow symlinks (use folder mode).

**Architecture:** Franger.app (setup and UI); the ES system extension (root, no UI, no keys); a session agent (prompts, briefly holds keys, mounts and unmounts images). They use mutually authenticated XPC. The ES extension also becomes the native backend for §4.5.

**Spike (before building):**

1. Encrypted image mounted on an app's data folder: round-trip a real app (SQLite, atomic saves); unmount with files open.
2. File mode: symlink into the vault, and the re-capture after a save by rename.
3. In a disposable VM with SIP off (before the entitlement arrives): AUTH exec held during a Touch ID prompt; response deadlines; uncached AUTH open on the mounted image; denying the raw device and `get_task`.

### 4.8 Infostealer defence

Scenario this targets: a malicious package (npm, PyPI, etc.) runs code as the user and antivirus doesn't catch it. Typical macOS stealers (Atomic, Banshee, Poseidon families; the 2025 Shai-Hulud and Nx npm incidents) do three things:

1. Copy plaintext credential files in milliseconds.
2. Phish the login password with a fake `osascript` dialog, check it (`dscl . -authonly`), then decrypt a copy of `login.keychain-db`, which yields browser cookie keys ("Chrome Safe Storage") and saved passwords.
3. Exfiltrate, persist, and sometimes spread by publishing with stolen tokens.

The defence is layered, in order of value:

**1. Credential inventory (leave less to steal).** Scan the home folder, not just projects, for plaintext credentials and weak keys:

- `~/.npmrc`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `~/.config/gh`, `~/.netrc`;
- AI and dev-tool tokens;
- shell history containing tokens;
- SSH keys without a passphrase.

Offer a fix for each: protect it (§4.7), move it to the Keychain or a credential helper, switch to short-lived credentials (`aws sso`, `gh auth` with the Keychain), or move the SSH key to the Secure Enclave (Secretive) or a hardware key (`sk-ed25519`). Also check package-manager settings: npm `ignore-scripts`, and a release-age cooldown (pnpm `minimumReleaseAge`, Yarn `npmMinimalAgeGate`). Works without the ES entitlement.

**2. Safe installs.** `frangerctl install -- npm install` (also pnpm, yarn, pip, bundler) runs the install under a sandbox profile:

- no reads of `~/.ssh`, `~/.aws`, browser profiles, Keychain files or other projects;
- network access only to the configured registries.

A malicious install script then runs but finds nothing. Measure compatibility with native-module builds (node-gyp). Works without the ES entitlement.

**3. Stealer-behaviour detections.** Each is a rule in the monitor (§4.5): it alerts with eslogger now, and blocks with native ES AUTH (M6). Stricter when the process descends from a package manager or `node` ("untrusted lineage"). Rules:

- `osascript` showing a password dialog (`display dialog … hidden answer`);
- `security dump-keychain` / `find-generic-password -w` / `export`;
- `dscl . -authonly`;
- reads or copies of `login.keychain-db` by anything except Apple's security services;
- new LaunchAgents, LaunchDaemons or login items created by untrusted processes;
- one process reading several unrelated credential stores;
- removing quarantine (`xattr -d com.apple.quarantine`) on downloaded executables.

**4. Credential firewall.** §4.7's gatekeeper, applied to well-known credential stores with preset, deny-by-default rules:

| Store | Allowed |
|---|---|
| Chrome/Brave/Edge cookies and login data | that browser only |
| Firefox `cookies.sqlite`, `logins.json` | Firefox only |
| `login.keychain-db` | Apple's security services only |
| `~/.ssh/id_*` | `ssh`, `ssh-agent`, `ssh-add` |
| `~/.aws/credentials` | the AWS CLI and SDK-signed tools the user approves |

The user can add tools ("Always" or "Just this time"). Needs native ES (M6/M7).

**5. Incident mode.** After an alert, turn what the monitor recorded into an action list:

- Tokens to rotate, with direct links (npm, GitHub, AWS and others).
- Browser sessions to sign out, if a cookie store was touched (stolen cookies bypass passwords and 2FA).
- Change the login password, if a password dialog appeared.
- Rotate SSH keys.
- Persistence added since the incident, to remove.
- The suspected package, the project it's in, and where else it's installed.

Record the timeline, redacted, for export.

**Limits:**

- Before native ES, layers 3 and 4 detect but don't prevent.
- A package running inside an app launched with secrets (`frangerctl run`) can read those secrets: keep injected secrets minimal and short-lived.
- A password typed into an unblocked fake dialog unlocks the Keychain file.
- Anything the user approves can be abused.
- Root access defeats all of it.

### 4.9 Persistence, permissions and browser audit

These extend §4.4 and §4.6, with baselines and change alerts:

- **Persistence:** LaunchAgents and LaunchDaemons (user and system), login and background items (`sfltool dumpbtm`; native ES `btm_launch_item_add`), configuration profiles, `sudoers`, shell startup files, cron and periodic jobs, SSH `authorized_keys`.
- **Privacy permissions (TCC):** which apps have Full Disk Access, Accessibility, Screen Recording, Input Monitoring and Automation; new grants since the last scan.
- **Browsers:** installed extensions per browser profile (wallet and recently added extensions highlighted), and profiles that sync passwords.
- **Dependencies:** lockfiles in each project checked for known-vulnerable or malicious versions (OSV); optionally, heuristics for malicious packages (GuardDog).
- **Network (later):** a Network Extension to link credential reads to outbound connections, the strongest signal of exfiltration.
- **Git history:** scan once it can be done without running `git` in an untrusted repo (§4.3).

## 5. Hardware-backed approval and policy engine (core requirement)

Allow users to require additional authentication before selected operations, including a physical **YubiKey**. Authentication must be part of the actual enforcement path, not just a UI confirmation that a CLI can bypass.

### 5.1 Policy examples

| Action | Suggested default | Optional stronger policy |
|---|---|---|
| View ordinary redacted findings | No extra prompt | Touch ID |
| Encrypt or migrate project | Explicit confirmation | Touch ID or YubiKey |
| Launch with development secrets | Project-scoped approval | YubiKey per launch or short session |
| Launch with production secrets | Fresh strong approval | YubiKey with PIN/user verification |
| Reveal or export plaintext secret | Fresh strong approval | YubiKey required; disable export entirely |
| Change authentication policy or enroll a new key | Existing strong factor | Existing YubiKey plus user verification |
| Remove a monitoring rule or trust an executable | Explicit confirmation | YubiKey for high-risk rules |
| Disable monitoring, remove protection or unlock all projects | Fresh strong approval | YubiKey required; no global unlock by default |
| Recover project keys | Explicit recovery workflow | Separate registered recovery key or offline recovery material |
| Install component updates | Verify release signatures automatically | YubiKey approval for manual high-risk changes |

Defaults are proposals, not fixed product decisions. Permit policies per project, environment, credential group and operation. Support `always`, `per session`, bounded time-to-live and `deny` modes. Production policies must not silently fall back to weaker factors when a hardware key is absent.

### 5.2 Factor options

- **Touch ID / macOS LocalAuthentication:** convenient local user verification, with explicit control over whether password fallback is allowed. Use Keychain access controls and Secure Enclave-backed keys where appropriate.
- **YubiKey FIDO2/WebAuthn or CTAP2:** verify fresh challenge-response assertions from enrolled keys; require user presence and, when configured, user verification/PIN. Validate challenge, credential identity, signature, origin/RP binding where applicable, flags and replay protections. Evaluate native integration and platform/library requirements in a spike.
- **YubiKey PIV:** evaluate hardware-backed signing or key agreement as an alternative for stronger cryptographic binding of key release. Provisioning, PIN/touch policy and recovery require careful design.
- **Multiple enrolled keys:** support a primary and separately stored backup. Treat enrolment, revocation and recovery as privileged operations.
- **Optional combined factors:** e.g. Touch ID AND YubiKey for production secrets, rather than allowing either factor to satisfy a policy.

Do not use YubiKey serial numbers, USB presence or a static OTP as evidence of strong fresh authorisation. Do not invent cryptography. FIDO2 authentication alone does not automatically encrypt a file or prevent a compromised broker from releasing keys. Evaluate supported hardware-backed key wrapping/derivation (such as PIV or compatible FIDO2 extensions) separately; hardware-enforced decryption may have device and platform limitations.

### 5.3 Enforcement design

1. Authenticated IPC request identifies the exact operation, project, environment and intended executable/command.
2. Policy engine evaluates caller identity, requested scope, risk and required factors.
3. Broker issues a fresh, expiring challenge bound to the operation and scope; display the action in a trusted approval UI.
4. Verify the enrolled factor response, then issue a single-use or tightly scoped authorisation grant.
5. Broker releases only the required secret material to the approved launch pathway; never return raw keys to arbitrary callers.
6. Record redacted audit evidence and invalidate grants on expiry, lock or relevant policy change.

Authenticate XPC peers using appropriate OS-provided identity and signing checks. Avoid trusting a caller-supplied PID/path alone. Do not let an independently callable Dotenvx executable bypass policies by retrieving the same decryption key from an unrestricted Keychain item or `.env.keys` file. If the chosen upstream integration cannot enforce this, use broker-owned key storage and a reviewed adapter, or change the component.

Bind approvals to the actual action; inspect executable identity and relevant project state. Recognise that interpreters, mutable scripts, plugins and dependencies weaken executable allowlisting. Keep launch contexts minimal; avoid inherited dangerous environment variables and shell interpolation.

### 5.4 Recovery and security boundaries

Provide tested recovery using a second enrolled key and/or explicitly configured offline recovery material. Explain that losing all required keys without recovery may render secrets inaccessible. Never create an undisclosed master bypass. Decide separately whether a deployment requires true hardware-bound decryption or broker-enforced hardware approval, and label the guarantee accurately.

A YubiKey cannot prevent authorised code from reading secrets after injection. An attacker with sufficient control over the OS or broker may bypass software policy; strong hardware-bound cryptographic release provides a different boundary. Monitor and document those limitations. Prefer short-lived/scoped credentials and future brokered API requests for high-value secrets.

## 6. Architecture

```mermaid
flowchart TD
    UI[SwiftUI app] --> CORE[Core orchestration and findings]
    CLI[Developer CLI] --> BROKER[Secret and approval broker]
    UI --> BROKER
    BROKER --> POLICY[Policy engine]
    POLICY --> FACTOR[Touch ID / YubiKey adapters]
    BROKER --> KEYSTORE[Keychain / hardware-backed keys]
    BROKER --> LAUNCH[Scoped process launcher]
    CORE --> SCAN[Isolated scanner adapters]
    CORE --> AUDIT[Native audit modules]
    ES[eslogger prototype / native ES extension] --> RULES[Event correlation engine]
    RULES --> CORE
    CORE --> DB[Local findings and audit database]
    BROKER --> DB
    REG[Signed component registry] --> SCAN
    REG --> BROKER
```

| Component | Proposed implementation |
|---|---|
| Desktop UI | SwiftUI |
| Core engine | Swift; typed interfaces and structured concurrency |
| IPC | Authenticated XPC with narrow operation schemas |
| Privileged helper | Minimal native service, installed through supported macOS mechanisms |
| Event providers | eslogger adapter initially; native Endpoint Security extension later |
| Secrets | Reviewed Dotenvx adapter and broker-owned key management |
| Hardware auth | LocalAuthentication and evaluated FIDO2/PIV integration |
| Scanners | Reviewed standalone binaries or libraries with constrained privileges |
| Storage | SQLite with restrictive permissions; evaluate encryption for sensitive metadata |
| Updates | Signed component manifest and application release process |
| CLI | Small native client using the same broker policies as UI |

Start with a modular monorepo. Prefer Swift for native integration; introduce another language only when an existing component or measurable requirement warrants it. Do not run the UI as root. Separate the privileged monitor, secret broker, scanner workers and UI. No scanner should have access to broker decryption keys. Restrict network egress and filesystem access where enforceable; document actual sandbox boundaries, especially for components requiring Full Disk Access.

## 7. Supply-chain security

Maintain a curated component catalogue, not an open plugin marketplace. Candidate projects: Dotenvx, Gitleaks, selected Objective-See implementations as references, osquery if justified, and OSV advisory data.

| Candidate | Licence | Use | Approach |
|---|---|---|---|
| OSV-Scanner | Apache-2.0 | Known-vulnerable and malicious package versions in lockfiles | Bundle |
| GuardDog | Apache-2.0 | Malicious npm/PyPI package heuristics | Bundle if the Python runtime cost is acceptable |
| YARA-X | BSD-3-Clause | Scan suspicious files and new persistence items; rules reviewed before shipping | Bundle the engine |
| Santa | Apache-2.0 | Binary and file-access authorisation over ES | Reference; recommend alongside Franger |
| Secretive | MIT | SSH keys in the Secure Enclave | Recommend as a fix |
| TruffleHog | AGPL-3.0 | Checks whether a found secret is still live | Don't bundle (licence); use only if the user installs it |
| Objective-See (KnockKnock, LuLu, BlockBlock) | GPL-3.0 | Persistence, firewall | Reference only; implement natively |

Bundling GPL or AGPL code would impose its terms on Franger: check every licence before adoption. Validate upstream capabilities, licences, redistribution rights and dependencies before selection. Prefer native implementations for small tasks rather than introducing large dependencies.

### Release pipeline

- Pin source commits, toolchains and transitive dependencies; verify provenance and upstream signatures where available.
- Review changes and dependency diffs before upgrading; require explicit release approval for security-sensitive changes.
- Build in isolated ephemeral workers with restricted network and no production secrets. Avoid arbitrary lifecycle scripts; use locked, reviewed dependencies.
- Generate SBOM, vulnerability report, licence notices and build provenance. Pursue reproducible builds where feasible.
- Sign binaries and manifests with protected release keys, ideally hardware-backed. Use macOS code signing, hardened runtime and notarisation as applicable.
- Verify signatures, expected hashes, versions and executable identity before use; secure installation paths against modification and race conditions.
- Use authenticated update metadata, expiry and anti-rollback protection; support safe recovery without silently installing vulnerable versions.
- Monitor advisories and upstream compromise reports; define emergency revocation and update procedures.
- No downloading and executing latest GitHub releases, Homebrew install scripts or npm packages on end-user machines at runtime.
- Test parsers against malicious output, oversized input, symlink traversal and command injection. Run component subprocesses without a shell and with explicit arguments, environment and timeouts.

Expose component name, version, source commit, licence, build provenance, permissions, last review and update status in the UI. Never claim a component was audited until it actually has been reviewed.

## 8. User experience

Onboarding: choose project roots, run initial read-only audit, review findings, protect a selected project, enroll optional hardware factors, then enable continuous monitoring if desired. Explain each macOS permission when requested. Do not require root or Full Disk Access for features that do not need it.

Navigation: Overview, Projects, Secrets, Credentials, Protected Files, Live Monitor, System Audit, History, Trusted Components, Authentication & Policies, Settings.

Key workflows: protect project; fix plaintext credentials found in the home folder; install packages safely; respond to an incident (rotate, sign out, remove persistence); encrypt a file or folder and approve the apps that use it; edit encrypted variables; run application; review secret finding; approve a sensitive action with YubiKey; investigate credential access incident; review system changes; manage trusted components; recover/revoke a hardware key.

## 9. Delivery roadmap

| Milestone | Scope | Exit criteria |
|---|---|---|
| M0 — feasibility | Review Dotenvx/Gitleaks licences and APIs; spike eslogger; test YubiKey FIDO2/PIV and Keychain policy; request ES entitlement | Document actual capabilities and threat boundaries; select integration approach |
| M1 — read-only MVP | SwiftUI shell, project discovery, secret scan, basic system audit, findings database | Useful redacted audit on a real developer Mac; no unnecessary permissions |
| M2 — protected projects | Encryption adapter, scoped broker, launch CLI/UI, migration and recovery | Compatible test projects run without plaintext env files or keys on disk |
| M3 — strong approval | YubiKey enrollment, Touch ID, policy engine, per-action challenges, backup/revocation | UI and CLI enforce policies; replay, bypass and recovery tests pass |
| M4 — monitoring | eslogger provider, sensitive asset rules, correlation, baseline and alerts | Detect simulated access, show provenance and coverage; resource limits met |
| M4.5 — stealer defence (no entitlement) | §4.8 layers 1, 2, 3 (alerts) and 5: credential inventory and package-manager checks, safe installs, stealer-behaviour rules, incident mode; §4.9 persistence, TCC and browser audit; OSV lockfile checks | Simulated npm stealer: safe install finds nothing to steal; the monitor alerts on each behaviour; incident mode lists the right actions |
| M5 — release hardening | Signed builds, component registry, update controls, security review, packaging | Signed/notarised release, documented recovery, independent review of privileged boundaries |
| M6 — native prevention | Approved ES extension, optional supported authorisation events, network correlation | Stable native monitoring; carefully tested blocking and safe failure behaviour |
| M7 — protected files | §4.7: file and folder vaults, gatekeeper rules, protected-items list, per-app approval, Finder action | Real apps run unchanged on protected data; every unapproved access is denied and reported; locking, restore and crash recovery tested |
| M8 — credential firewall | §4.8 layer 4 on M7's gatekeeper; layer 3 rules switched to blocking | Simulated stealer is denied every preset store and blocked from fake dialogs and Keychain dumping, with no breakage of normal browser, SSH or CLI use |

Start the hardware-auth feasibility spike in M0, not as a late bolt-on. Do not ship a secrets feature advertised as YubiKey-protected before actual broker enforcement and recovery are validated. Apple entitlement approval is a dependency for native ES, not for the read-only MVP. No fixed delivery date until feasibility and component review are complete.

## 10. Testing and release acceptance

- Use synthetic credentials and harmless simulated file access; no live malware on the primary workstation.
- Test Rails, Laravel, Next.js and Docker Compose compatibility, including failed launch and migration rollback.
- Assert secrets never appear in persistent logs, command arguments, crash reports or exports.
- Test hardware key absent, wrong key, cancelled touch, incorrect PIN, replayed assertion, expired grant, revoked key, policy downgrade and backup-key recovery.
- Attempt bypass through direct upstream CLI invocation, alternate IPC callers, modified project scripts, environment inheritance and unrestricted Keychain access.
- Stealer defence: synthetic stealer packages that reproduce known behaviour (file grabbing, fake password dialog, `security`/`dscl` calls, Keychain copy, LaunchAgent, exfiltration to a local sink). Never use real malware on the primary workstation.
- Protected files: attempt access from unapproved apps, injected or debugged approved apps, raw device reads, rename and link tricks, writes while locked, and registry tampering; crash and power-loss during encrypt and restore.
- Test tampered components/manifests, unsigned updates, downgrade attempts, malicious scanner output and interrupted installs.
- Measure CPU, memory, disk and event loss under realistic developer workloads; define budgets after baseline measurements.
- Validate failure reporting when permission is denied, the monitor stops, storage fills or an upstream schema changes.
- Review privilege boundaries, sandbox limitations, code signing and update trust independently before public distribution.

## 11. Open decisions

- Product name, licence and commercial model; initial macOS version and Apple Silicon/Intel support.
- Dotenvx key-store integration and whether a separate broker adapter can enforce all policies without weakening upstream encryption.
- FIDO2 versus PIV for approval, and whether hardware-bound decryption is required in addition to approval.
- Recovery UX and acceptable fallback policies for development versus production secrets.
- Whether osquery and Objective-See code are necessary or native checks are simpler; licences and review effort.
- Required permissions and safe isolation strategy for each component; production ES entitlement outcome.
- Distribution, notarisation, update infrastructure and independent security review budget.
- Performance targets and false-positive tolerance after real workload measurements.
- Stealer defence (§4.8): which sandbox mechanism to use for safe installs (`sandbox-exec` profiles are deprecated but work; alternatives are a container or VM); default allow-lists for the credential firewall; whether to bundle GuardDog (Python).
- Protected files (§4.7): idle-lock defaults; whether "Just this time" approvals survive app relaunch; how to handle apps that refuse symlinks or keep files open indefinitely.

## 12. Reference starting points

These are candidate documentation and upstream projects, not a verified or approved dependency list. Confirm current versions, capabilities, licences and Apple requirements during M0.

- Apple Endpoint Security: https://developer.apple.com/documentation/endpointsecurity
- Apple ES entitlement: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client
- Apple LocalAuthentication: https://developer.apple.com/documentation/localauthentication
- Apple Security: https://developer.apple.com/documentation/security
- Dotenvx: https://github.com/dotenvx/dotenvx
- Gitleaks: https://github.com/gitleaks/gitleaks
- Objective-See: https://objective-see.org/
- osquery: https://github.com/osquery/osquery
- OSV: https://osv.dev/
- Yubico developer resources: https://developers.yubico.com/
- FIDO Alliance specifications: https://fidoalliance.org/specifications/
- SLSA supply-chain framework: https://slsa.dev/

