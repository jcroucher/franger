# Franger — SSH Credential Security & Remediation

**Status:** Proposed implementation plan (received 14 Dec 2026). How it maps onto Franger's milestones, and what has been built, is in `PLAN.md` §5.2 ("SSH credentials") and at the end of this file.
**Platform:** macOS (native Swift/SwiftUI application)
**Scope:** SSH credential discovery, auditing, guided remediation, monitoring, policy enforcement and hardware-backed signing.
**Design principle:** Every actionable finding should explain the risk, offer a safe fix where possible, and verify the resulting state.

## 1. Objectives

Franger should make SSH credential security visible and manageable without requiring users to memorise terminal commands. It should answer:

- What SSH credentials exist on this Mac, including keys exposed by external agents?
- Which are encrypted at rest, loaded into an agent, hardware-backed or currently usable without approval?
- Which hosts and accounts appear to use each key?
- What can an infostealer copy or use right now?
- What can Franger fix, and what requires user or server-side action?
- Who or what requested a signature, and was it approved?

The application should distinguish detection, guided remediation, verified enforcement and unknown state. Never imply a credential is safe merely because it was not found or because a command exited successfully.

### Non-goals

- Building a general password manager in the initial release.
- Automatically connecting to every remote server or changing remote authentication without explicit approval.
- Collecting private keys, passphrases, PINs or signing data in telemetry.
- Claiming protection against an attacker with unrestricted control of the operating system.
- Treating arbitrary shell commands as a remediation interface.

## 2. Threat model

Protect against opportunistic credential theft, unencrypted or weakly protected keys, excessive agent exposure, accidental insecure configuration and unauthorised signing requests. Consider malware running as the logged-in user, malicious browser extensions with native execution capability, compromised development tools and untrusted remote hosts receiving forwarded agents.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Private key copied from disk | Passphrase encryption; migrate to non-exportable keys | Weak passphrases, previously stolen copies, malware capturing passphrases |
| Loaded software key used without approval | Agent expiry and per-use approval | Existing sessions, compromised prompts, alternate agents |
| Hardware-backed key abused | Per-signature presence/verification and narrow policy | User tricked into approving; compromised client or established session |
| Forwarded agent abused | Disable by default; destination constraints where supported | Existing forwarded connections and trusted-host compromise |
| Remote authorised key remains valid after theft | Rotate and revoke on every affected server/provider | Unknown destinations and missed revocations |

A passphrase added today does not invalidate a previously stolen private key. Unloading a key does not terminate existing SSH sessions or remove remote authorisation. A hardware-backed key is intended to resist export, not to make a compromised workstation trustworthy.

## 3. SSH dashboard

Provide a dedicated Credentials > SSH view with search, filters, grouping by owner/client, and a summary of actionable findings.

Each key row should display:

- Friendly name, algorithm, bit length where applicable, SHA-256 public fingerprint and comment.
- Storage type: software file, Secure Enclave, FIDO2/security key, external agent, certificate or unknown.
- On-disk protection: encrypted, unencrypted, not applicable or unknown.
- Agent state: loaded, not observed loaded, unavailable or unknown (per agent).
- Signing policy: confirmation, timeout, hardware presence, user verification, destination constraints, or unknown; show provenance.
- Expiry/remaining lifetime only where actually known; certificate expiry separately.
- Associated host aliases and inferred identities; distinguish configured from confirmed remote authorisation.
- File path, permissions, owner, observed timestamps and last observed signing event where available.
- Findings, recommended fixes, and a Fix button or Review action.

Example: `Production | ED25519 | encrypted | loaded | confirmation unknown | 2 findings`.

Use independent status fields: an encrypted key may be loaded and usable; a FIDO2 key-handle file is not an ordinary exportable private key. A key not currently loaded may still be accessible through another agent or file. Do not collapse these into a single misleading locked/unlocked indicator.

## 4. Discovery and capability detection

### 4.1 Files and configuration

- Scan `~/.ssh` and explicitly configured identity paths; support user-selected additional locations, not an unrestricted filesystem crawl by default.
- Discover public keys, private-key headers, SSH certificates, `authorized_keys`, `known_hosts` and user/system SSH configuration as relevant.
- Resolve `Include`, `Host`, `Match`, `IdentityFile`, `IdentityAgent`, `IdentitiesOnly`, `ForwardAgent`, `AddKeysToAgent`, `UseKeychain`, `ProxyJump` and connection multiplexing settings.
- Use safe parsing and, where appropriate, `ssh -G` with awareness that configuration can invoke `Match exec`; do not evaluate untrusted configuration automatically.
- Inspect supported private-key container metadata to determine encryption without decrypting it. Unknown formats remain unknown. Do not repeatedly attempt empty passphrases or prompt during scanning.
- Deduplicate by public fingerprint, not filename. Retain all observed locations and agent associations. If the public fingerprint cannot be determined without unlocking, create a provisional record.
- Handle symlinks, hard links, ACLs, non-standard formats, network volumes and inaccessible files explicitly. Never follow symlinks into arbitrary locations for mutation.

### 4.2 SSH agents

- Discover the current `SSH_AUTH_SOCK`, Franger-managed sockets and explicitly configured external sockets.
- Support Apple's OpenSSH agent, standard OpenSSH, Secretive, 1Password and other agents via capability adapters where available.
- Use the SSH agent protocol or `ssh-add -l` / `ssh-add -L` with an explicit socket and bounded timeouts.
- The standard agent identity listing does not expose arbitrary keys' remaining lifetime, confirmation requirement or full constraint set. Mark these unknown unless the managing agent supplies trustworthy metadata.
- Do not enumerate unrelated users' sockets or bypass access controls. Shell, GUI, IDE and multiplexed sessions can use different agents.

### 4.3 Hardware and Keychain

- Discover supported Secure Enclave identities through Franger's own store and cooperating agents; do not assume other apps' private key records are enumerable.
- Identify FIDO SSH key types (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) and supported token capabilities. Resident-key enumeration must be explicit and may require PIN/touch.
- Distinguish FIDO presence from user verification and PIV policy; a YubiKey is not a single authentication mechanism.
- Inventory accessible SSH-related Keychain metadata only. Do not bulk-read passwords or trigger unexpected Keychain prompts. If storage/caching cannot be verified, report unknown.
- Probe installed SSH binaries and their supported flags. macOS system OpenSSH, Homebrew OpenSSH and third-party agents may differ, especially for FIDO providers and Apple-specific Keychain options.

## 5. Findings and recommended policy

Severity should be contextual, configurable and based on observed evidence.

| Finding | Default priority | Suggested action |
|---|---|---|
| Exportable private key without passphrase | High; critical for privileged exposure | Encrypt or rotate to hardware-backed key |
| Excessively permissive private-key permissions/ACL | High | Restrict access |
| Privileged key loaded indefinitely without confirmation (verified) | High | Reload with constraints or migrate |
| Agent constraints unknown | Informational / review | Move to managed policy or inspect provider |
| Persistent Keychain passphrase retrieval | Policy-dependent | Review and optionally remove specific cached entry |
| Unrestricted forwarding to untrusted host | High | Disable forwarding or constrain destinations |
| Key shared across unrelated clients | Medium/high depending on privilege | Create separate identities and migrate |
| Weak/unsupported algorithm | Context-dependent | Rotate; do not equate RSA key format with SHA-1 signatures |
| Expired or expiring SSH certificate | High / warning | Renew through configured issuer |
| Unexpected key creation or modification | Review/high depending on context | Inspect, correlate and quarantine only with approval |

Recommended presets: personal development (short approval window), production/admin (every new signing operation), unattended automation (separate scoped identity), emergency recovery (separate hardware key). Policies must not silently weaken hardware or server-side requirements.

## 6. Actionable remediation — first-class feature

Every finding should have a remediation descriptor containing risk, evidence, available actions, prerequisites, impact, user inputs, exact proposed changes, verification steps and recovery instructions. Where automatic remediation is impossible, offer a copyable manual procedure or guided migration rather than a deceptive Fix button.

### 6.1 Common workflow

1. User clicks Fix on a finding or credential.
2. Franger refreshes evidence and checks supported capabilities, file identity, permissions, agent socket and conflicting settings.
3. A native sheet explains the problem, proposed change, possible disruption and whether the public fingerprint will change. Allow viewing the exact command and argument list or configuration diff.
4. Collect only required inputs; authenticate the user with a suitable mechanism for sensitive actions.
5. Execute a typed, allowlisted action. Use direct subprocess arguments rather than interpolated shell commands. For interactive commands, use a dedicated visible PTY/terminal session or native API designed for secrets. Do not pass secrets via argv, environment, clipboard or shell history.
6. Display sanitised progress and allow cancellation where safe. Handle failure, partial success, timeout and unexpected prompts without continuing blindly.
7. Verify the effective state independently, refresh the dashboard, and record a redacted audit event. If verification fails, report partial/unknown rather than success.
8. Offer follow-up actions for related findings, such as removing a loaded agent identity after encrypting its disk file.

### 6.2 Worked example: add a passphrase to an unencrypted private key

Finding: `~/.ssh/id_ed25519` is an unencrypted software key.

Button: Add passphrase…

The sheet should show the fingerprint, file path, permissions, affected configured hosts, currently observed agent state and a warning that previously copied keys remain usable. Offer encryption in place or a separate guided rotation workflow if compromise is suspected.

Preflight: verify ownership, regular-file status, supported key format, safe directory, current file identity and fingerprint; refuse unsafe symlink/hard-link or concurrent-change cases. Check that the key is not a hardware key handle or public key. Ask the user to confirm automation impact where applicable.

Run the installed, trusted `ssh-keygen` binary with arguments equivalent to:

```
/usr/bin/ssh-keygen -p -f "$HOME/.ssh/id_ed25519"
```

Use the command's own interactive prompts for old passphrase (if applicable), new passphrase and confirmation; Franger must not record the terminal transcript during secret entry. Do not use `-N` or `-P` with secrets on the command line. The example path is illustrative; the actual path is passed as a single validated argument, not shell-expanded text.

Where supported, expose a reviewed KDF rounds setting (`-a`) after benchmarking and capability checks. Do not invent a universal rounds value or allow an accidental empty passphrase when the action is explicitly to add encryption. If the native flow cannot prevent empty input, verify afterward and report that the fix failed.

Postflight: verify the file remains readable in its expected format, is now encrypted, has appropriate permissions and preserves the same public fingerprint. Check that a public key file, if present, matches. Do not silently add a Keychain entry. If the identity is still loaded in any observed agent, offer to unload or reload it with constraints; explain that encryption alone does not change agent state.

Recovery: preserve recoverability using a reviewed atomic-write strategy where supported; never create a plaintext backup in a general-purpose backup directory, logs or cloud sync. If a safe recovery strategy is unavailable, explain the risk before invoking an in-place mutation. Existing backups or stolen copies may remain unencrypted. If compromise is suspected, guide rotation instead.

Expected result: same public key, encrypted private file, separately reported agent status; no remote server changes required unless rotating.

### 6.3 Remediation catalogue

| Action | Implementation / example | Verification and caveat |
|---|---|---|
| Restrict private-key permissions | Native file APIs or `chmod 600` on a validated owned file | Re-read mode, ownership, ACL and link state; do not blindly chmod all SSH files |
| Restrict SSH directory permissions | Native APIs or `chmod 700` on a validated user directory | Check effective access and intentional sharing; no recursive blanket operation |
| Unload one agent identity | `ssh-add -d <identity>` with selected socket, or agent API | Re-list identities and check fingerprint; other agents/sessions unaffected |
| Lock down managed agent | Franger internal deny-new-signatures policy; optionally unload selected external identities | Confirm policy and loaded-key state; do not claim established sessions ended |
| Reload with timeout and confirmation | `ssh-add -c -t 900 <private-key>` after explicitly removing existing identity where needed | Confirm commands succeeded; external lifetime/confirmation often cannot be independently queried; note askpass dependency |
| Disable automatic agent loading | Edit selected user SSH config scope to `AddKeysToAgent no` | Validate effective config; existing loaded keys unaffected |
| Disable Keychain retrieval | Set `UseKeychain no` where supported; offer separate targeted cache removal | Verify effective Apple SSH config and specific entry where accessible; never bulk-delete Keychain records |
| Disable agent forwarding | Set `ForwardAgent no` for selected host or default scope | Verify effective configuration; existing connections may remain forwarded |
| Select explicit identity | Set `IdentityFile`, `IdentitiesOnly yes` and optionally `IdentityAgent` per host | Verify resolution without making unintended network connections |
| Rotate software key | Generate new key, preserve old until migration completes | Verify new fingerprint and encryption, then track remote registration/revocation |
| Create hardware-backed key | Supported Secure Enclave, FIDO2 or PIV provider workflow | Verify capability and test actual signing; register new public key remotely |
| Remove obsolete local key | Quarantine/delete only after migration and explicit confirmation | Verify selected file removed; local removal is not remote revocation or guaranteed secure erasure |
| Renew certificate | Invoke explicitly configured, trusted issuer workflow | Verify fingerprint, principal, validity and issuer; never invent credentials |

Commands are illustrative, not an unrestricted command execution facility. `ssh-add -c` requires a functioning confirmation mechanism; a reload should not proceed as protected if approval prompts cannot work. If removal succeeds but re-add fails, report the key as unloaded and provide recovery.

### 6.4 Configuration editing

Use an SSH config parser that preserves comments and unknown directives. Show a diff and effective scope before writing. OpenSSH commonly uses the first obtained value, so appending a directive at the end may not override an earlier one. Account for includes, host patterns and command-line overrides. Validate staged configuration safely, perform atomic writes where feasible, preserve intended permissions, and retain protected non-secret configuration rollback data. Detect concurrent edits and abort rather than overwrite.

### 6.5 Rotation wizard

1. Select new key type and policy; generate key via a supported provider.
2. Display the new public key and fingerprint, never private material.
3. List known configured destinations and allow manual additions. Mark this list as incomplete unless confirmed against a trusted inventory.
4. Guide registration in GitHub, server `authorized_keys`, hosting panels or other providers. Integrations must be separately authorised and narrowly scoped.
5. Test new authentication against each user-approved destination with an explicitly selected identity. Do not silently fall back to the old key.
6. Only after confirming access and a recovery route, revoke old remote keys per destination. For suspected active compromise, prioritise incident-response revocation and alternate recovery access rather than waiting on a routine migration.
7. Unload and retire the old local key; track unresolved destinations and avoid claiming complete revocation prematurely.

### 6.6 Bulk remediation

Allow batch selection for low-risk, independent actions (e.g. permission fixes), with per-item preview, explicit confirmation, stop-on-error option and individual verification. Never batch key deletion, rotation, passphrase entry or server-side revocation by default. A Fix All button must not become a privileged shell runner.

## 7. Native SSH agent and policy enforcement

Build a separate, minimal signing service with an explicit opt-in socket; do not replace the system agent silently. Support SSH agent identity listing and signing with strict message framing, size limits, request timeouts and concurrency control. Implement or explicitly reject unsupported operations, including forwarding/session binding extensions and identity mutation. Do not delegate unknown identities to an unrestricted agent by default.

Per-key policies:

- Approval on every signature, timed approval, or until lock/sleep (where enforceable).
- Separate authentication factors: local Touch ID, hardware presence, hardware user verification, remote approval, software passphrase.
- Revoke cached approvals on lock, sleep, logout, policy change, token removal and emergency lockdown as applicable.
- Use monotonic deadlines and conservative expiry; avoid extending approval windows automatically.
- Optional application and destination policy, only enforced when reliable context exists. A plain SSH signing request does not necessarily establish the remote hostname or originating GUI app. Local socket peer identity, process ancestry, OpenSSH session binding and host-key-based destination constraints have limitations; fail closed for policies requiring unavailable context.
- Display key fingerprint, requesting process (verified or unverified), destination evidence, forwarding status and approval scope. No misleading hostname inferred from a comment alone.

Touch ID approval on a software key is not equivalent to generating a non-exportable Secure Enclave key. Implement signing with the platform's supported key types (typically P-256 for Secure Enclave), and avoid exporting plaintext software keys into persistent storage. If software-key support is added, use reviewed libraries, short lifetimes and best-effort memory hygiene; do not promise that process memory is immune to same-user or privileged compromise.

## 8. Hardware-backed signing and remote work

### Local signing

- Evaluate native Security/CryptoKit APIs and Secretive as references; review licensing before incorporating code.
- Secure Enclave key creation with an appropriate access-control policy and explicit user approval; handle lockout, unavailable biometrics and recovery without silently downgrading policy.
- FIDO2 SSH via supported OpenSSH/security-key provider, or a separately reviewed implementation; PIV via a compatible provider as a distinct mode.
- Require physical presence and/or PIN/user verification according to key and server policy. Probe capabilities; do not assume all tokens or agents support the same behaviour.
- Provide a spare-key enrolment and recovery guide. Non-exportable keys cannot simply be restored on replacement hardware.

### Remote signing (later phase)

Support the scenario where a user controls their Mac via Screens from an iPad and needs to initiate SSH from the Mac. The local Mac agent sends an authenticated signing request to a paired iOS/iPadOS companion that holds a separate non-exportable key. The device displays the exact approval scope and uses Face ID/Touch ID or a supported hardware token before signing. Register that mobile key's public identity on the destinations that should accept it.

Use mutually authenticated pairing, encrypted transport (Tailscale optional), unique request IDs/nonces, short expiries, replay protection, payload binding, policy checks, explicit denial and revocation of paired devices. Authenticate the actual signing operation, not a generic push approval. Do not assume iPad hardware keys can be forwarded by Screens or by every SSH client. A disconnected/locked mobile device must fail closed; no automatic password fallback. Validate iOS background execution, notifications and supported signing APIs before committing to a product design.

## 9. Monitoring and incident response

### Monitor

- Creation, deletion, permission changes and modifications of SSH credential files and configuration.
- Observed file access events, agent socket activity where available, and changes in agent identity sets.
- Every signing request handled by Franger, approval/denial, key fingerprint and verified process/destination context.
- Changes to local `authorized_keys` and relevant SSH settings; remote files require a separate integration.
- New or unexpected SSH processes/connections, correlated with signing events where possible.

Use filesystem notifications, agent polling and existing Franger monitoring adapters. FSEvents is not a file-read audit mechanism. Apple's eslogger can provide supported Endpoint Security observation events subject to OS capabilities and permissions; it cannot itself deny access. A separately entitled Endpoint Security client may enable certain authorisation controls later. Do not make entitlement-dependent prevention a release prerequisite or present observation as blocking.

### Incident actions

Provide Lock down SSH: deny new Franger signatures, cancel pending requests, revoke approval windows and optionally unload selected external agents after confirmation. Show what cannot be controlled: existing SSH sessions, multiplexing sockets, other agents, remote authorisation and stolen copies. Offer guided session termination and rotation, never indiscriminately kill all SSH processes or delete keys.

Audit records must contain timestamps, action, fingerprint, outcome, evidence level and sanitised context, not passphrases, PINs, full signing payloads or private-key material. Logs stored locally with restrictive permissions, retention controls and optional explicit export. Local logs are not tamper-proof against privileged malware.

## 10. Architecture

| Component | Responsibility |
|---|---|
| SwiftUI SSH dashboard | Inventory, findings, remediation sheets, policies, audit views |
| Discovery service | Read-only scanners, public metadata, fingerprints, agent adapters |
| Policy engine | Contextual rules, severity, unknown states, supported actions |
| Remediation coordinator | Typed actions, preflight, user approval, execution, verification, recovery |
| Command executor | Trusted binary resolution, argument arrays, PTY interaction, timeouts, redaction |
| Configuration editor | Parser, scoped changes, staged validation, atomic writes, diff and rollback |
| Signing service | Isolated SSH agent, key providers, request policy, approvals, audit |
| Monitoring adapters | Filesystem/Endpoint Security observation and correlation |
| Local metadata store | Inventory, policy, evidence, audit; no private keys or passphrases |
| Mobile companion (later) | Pairing, non-exportable keys, remote signing and approval |

Model entities: Credential, KeyLocation, AgentEndpoint, AgentIdentity, HostAssociation, Evidence, Finding, RemediationAction, RemediationRun, SigningPolicy, SigningRequest, AuditEvent.

Each observed property carries source, observed time, confidence/state and optionally a capability limitation. Suggested evidence states: verified, reportedByProvider, inferred, unknown, notApplicable. Remediation states: planned, awaitingApproval, running, verificationPending, verified, failed, partial, cancelled.

### Security boundaries

- Default to user privileges; avoid a root helper for user SSH files. If a system-level helper becomes essential, narrowly scope its API and authenticate callers.
- Resolve trusted executable paths explicitly, validate binaries as appropriate, use a minimal environment and never invoke `sh -c` for user-derived arguments.
- Treat filenames, comments, SSH configs, external agent replies and subprocess output as untrusted data. Sanitize control sequences; prevent command injection, path traversal, symlink races and oversized messages.
- Use safe file descriptors and identity checks before mutation; avoid time-of-check/time-of-use races where possible. Refuse unsafe situations rather than guessing.
- Isolate signing from GUI and monitoring; authenticate IPC using supported macOS mechanisms. Same-user processes can be adversarial: socket permissions and process names alone are not sufficient authorisation.
- Require explicit consent before replacing an agent, modifying config, enabling remote access or touching remote servers. Never send credential inventory to external services by default.
- Keep dependencies minimal, pinned, reviewed and reproducibly built where practical. Review third-party licensing and update provenance.

## 11. Delivery phases

- **Phase 1 — Read-only inventory and findings.** Implement file discovery, public fingerprinting, encryption classification, permission checks, standard agent listing, basic host associations and capability reporting. Deliver dashboard and evidence-aware findings. No prompts during background scans.
- **Phase 2 — Guided fixes (MVP).** Implement add/change passphrase, permissions repair, unload/reload with constraints, scoped configuration edits and verification. Include native confirmation sheets, interactive command execution, sanitised audit history and failure handling. This phase is essential to the MVP, not an optional future enhancement.
- **Phase 3 — Monitoring and migration.** Implement change notifications, agent state refresh, local monitoring correlation, rotation wizard and targeted lockdown of supported external identities. Add provider adapters based on actual compatibility.
- **Phase 4 — Franger-managed agent.** Implement isolated signing service, per-use/timed approval, revocation, audited signing and explicit opt-in SSH config integration. Start with supported key providers and strict protocol tests.
- **Phase 5 — Hardware-backed keys and advanced policies.** Integrate Secure Enclave and supported YubiKey mechanisms; add rotation tooling, reliable destination constraints where supported, and process-context policies with clear limitations.
- **Phase 6 — Remote approval and advanced prevention.** Prototype iOS companion, pairing and remote signing. Evaluate Endpoint Security entitlement feasibility separately; add enforcement only if supported and independently tested.

## 12. Testing and acceptance criteria

Use temporary fixtures and disposable test accounts/servers. Never run destructive tests against the developer's real `~/.ssh`.

- Discover encrypted, unencrypted, public-only, malformed, hardware-handle and unsupported keys without exposing secret contents or prompting.
- Recognise duplicate fingerprints across disk and multiple agents; display unknown policy correctly.
- Add a passphrase to a test key using interactive prompts; verify encryption and unchanged fingerprint. Test cancellation, wrong old passphrase, empty new passphrase, permission errors, concurrent changes and interrupted execution.
- Demonstrate that a still-loaded identity is not reported locked after encrypting its file.
- Repair file permissions without altering unrelated files or following malicious symlinks; exercise ACL and hard-link edge cases.
- Unload/reload one test identity against the correct agent; show partial failure and unsupported confirmation helpers accurately.
- Test SSH config precedence, includes, comments, conflicting edits, unsafe `Match exec` and rollback.
- Test hostile filenames, control characters, shell metacharacters, invalid agent responses and oversized requests; ensure no unintended execution or secret logging.
- Verify hardware signing, denial, token removal, unavailable biometrics and key recovery guidance on supported devices.
- Verify expiry, screen-lock revocation, sleep, concurrent requests, denied approvals and emergency lockdown in Franger-managed agent.
- Test remote approval replay, wrong device, stale requests, payload mismatch, cancellation and offline behaviour before enabling release.
- Test rotation against a disposable host: new key works before old key is revoked, and old key no longer works afterward.

**MVP done when:** a user can discover an unencrypted software key, click Fix, enter a passphrase through a safe interactive workflow, see the independently verified encrypted state, and understand whether it remains loaded in an agent — without manually copying a terminal command. Permission and agent/config fixes must meet the same preview/execute/verify standard.

## 13. Implementation decisions to validate

- Existing Franger architecture and language conventions have not been inspected for this plan; Swift/SwiftUI is an assumed native implementation direction, not a mandate to rewrite existing code.
- Exact macOS/OpenSSH versions, FIDO provider support, external agent APIs, Keychain behaviour and Endpoint Security entitlements require capability testing on supported targets.
- Choose a reviewed PTY implementation and safe recovery strategy for passphrase changes before shipping that action.
- Decide whether software-key signing belongs in Franger's own agent or should remain delegated to established agents in early releases.
- Decide minimum macOS/iOS versions and how to support non-Touch-ID Macs.
- Conduct an independent security review of the signing service and remediation executor before treating Franger as a production credential protection boundary.

## 14. Primary technical references

Use the installed binaries' manual pages and runtime capabilities as the source of truth for a specific Mac. These upstream references are starting points, not a claim that every capability is available on every macOS release.

- OpenSSH manuals: https://man.openbsd.org/ssh-keygen, https://man.openbsd.org/ssh-add, https://man.openbsd.org/ssh_config, https://man.openbsd.org/ssh-agent
- OpenSSH portable protocol documentation: https://github.com/openssh/openssh-portable
- Apple Endpoint Security: https://developer.apple.com/documentation/endpointsecurity
- Apple Secure Enclave and Security APIs: https://developer.apple.com/documentation/cryptokit/secureenclave and https://developer.apple.com/documentation/security
- Apple Local Authentication: https://developer.apple.com/documentation/localauthentication
- Secretive reference implementation: https://github.com/maxgoedjen/secretive

## Status in Franger

- **Phase 1 built (14 Dec 2026):**
  - `app/Sources/FrangerCore/SSHInventory.swift`, the SSH section of the Credentials page, and `frangerctl ssh`.
  - Tested in `SSHInventoryTests` on synthetic folders and a fake agent; fingerprints are checked against `ssh-keygen -l`.
  - What it does and doesn't cover is in `PLAN.md` §5.2 under "SSH credentials".
- **Phase 2 built (14 Dec 2026):**
  - `SSHRemediation.swift` and `PTYProcess.swift`, the Fix sheets, and `frangerctl ssh fixes|fix|log`.
  - Tested in `SSHRemediationTests` with throwaway keys and a throwaway agent.
  - The MVP criterion is met in tests: an unencrypted key gets a passphrase through ssh-keygen's own prompts, then it is verified as encrypted with the same fingerprint, and its agent state is reported with an offer to unload.
- **Phase 3 built (14 Dec 2026):**
  - `SSHWatch.swift`, `SSHRotation.swift`, `SSHLive.swift`, and `RotationViews.swift`; tested in `SSHPhase3Tests`.
  - Not done in phase 3:
    - Targeted lockdown of external agents (this is unloading per key, already in phase 2).
    - Provider adapters beyond listing Secretive and 1Password.
    - Correlating the monitor's SSH key reads with signing (needs phase 4's agent).
- **Phase 4 built (14 Dec 2026):**
  - `Sources/FrangerAgent` (SigningAgent, AgentServer, PeerIdentity, HostSignature, SSHEncoding), the `insertConfig` fix and `frangerctl agent status|log|use`. Tested in `FrangerAgentTests`, including the real `ssh-add`, `ssh-keygen -Y sign` and `-Y verify` against the socket.
  - The app starts hosting the agent in phase 5, when there are keys to serve. Revoking approvals on lock and sleep is wired there too.
- **Phase 5 built (14 Dec 2026):**
  - `SecureEnclaveProvider`, `LocalAuthApprover`, `KnownHosts`, the app's `AgentHost` and `AgentViews`, `frangerctl agent keys|create`, and `docs/ssh/recovery.md`.
  - Not done in phase 5:
    - Secure Enclave keys as a choice inside the rotation wizard (they're made in the agent card instead);
    - YubiKey keys served through Franger's agent (they work through ssh directly, which is the better path);
    - per-process policy presets beyond the allow list.
- **Phase 6 prototyped (14 Dec 2026):**
  - `RemoteSigning.swift` (`RemoteProvider` on the Mac, `CompanionCore` for the device) and `RemoteSigningTests`, covering every case this plan's test list names for remote approval.
  - Disabled. See `docs/ssh/remote-approval.md` for the design and what must exist before enabling it.
  - The Endpoint Security prevention part waits for M6/M8.
- **Decisions so far:**
  - The agent is queried natively (identity listing only), not through `ssh-add`.
  - 1Password's agent is only queried on request, because it may prompt.
  - Settings are parsed, never evaluated with `ssh -G`.
  - Software-key signing stays with established agents until phase 4.
  - Passphrases are changed on a copy, which is swapped in with a rename. ssh-keygen rewrites in place, and an interruption could otherwise corrupt the key.
  - `ssh-add -c` isn't offered: macOS ships no ssh-askpass, so every signature would fail.
  - The minimum passphrase length is 10.
  - A rotation login test counts only when ssh's debug output shows the server accepted the new key's fingerprint. Otherwise a still-working old key, or a config IdentityFile, could make it pass.
  - Change tracking stores no hash of private key files.
  - Franger's agent refuses a session binding whose host signature doesn't verify. Destination policies need a binding: with none, the answer is no.
  - Approval windows are per key and per program, and run on the monotonic clock.
  - A client counts as verified only if its signature chains to Apple (`anchor apple`, or `anchor apple generic` with a team). Its identity is `apple:<id>` or `<TEAM>:<id>`, and it's read from the audit token rather than the PID. Unverified programs never get an approval window.
  - A Secure Enclave key's protection is fixed when it's made.
    - "Touch ID every use" is the default, and Franger doesn't ask as well.
    - With "Franger asks", the Enclave signs for whoever presents the handle while the Mac is unlocked. Until handles move into the data-protection keychain under Franger's access group (needs the signed release, M5), a same-user program that reads the handle file can sign on this Mac without asking, though it can't copy the key off. The UI and CLI say so.
    - The policy file has the same limitation. It doesn't matter for "Touch ID every use" keys.
  - A lockdown persists across agent restarts and app relaunches until the user resumes.
