# M3: strong approval (YubiKey, policies, recovery)

Status, 12 Dec 2026: built and tested with a software FIDO2 authenticator and the real Secure Enclave (with a test key that has no biometry requirement, so it never prompts). The real-YubiKey run is `app/scripts/m3/yubikey-check.sh`, which you run yourself because it needs touches.

## What it does

Each protected env file has a **policy**:

| Policy | Who can open the key |
|---|---|
| `touch-id` (default) | Touch ID |
| `yubikey` | any enrolled YubiKey (several can be enrolled as backups) |
| `touch-id-or-yubikey` | either |
| `touch-id-and-yubikey` | both together |
| `deny` | nothing except the recovery code; `run` refuses the file |

The recovery code can open every key, because recovery is its whole purpose (PLAN §5.4).

```sh
frangerctl keys enroll-yubikey NAME [--pin]   # Touch ID to approve, then 2 touches; nothing stored on the key
frangerctl keys policy PROJECT --require R [--file NAME]...
frangerctl keys revoke RECIPIENT-ID
frangerctl keys rewrap                         # add wraps for a newly enrolled key
frangerctl keys rotate-recovery-code           # adds a new code; the old one is retired once you type the new one back
frangerctl keys confirm-recovery-code          # finish an unconfirmed rotation
frangerctl protect PROJECT --apply --require R
```

The app's **Authentication & Policies** page shows:
- the enrolled factors;
- each protected file and its policy;
- how each rule is enforced.

For now, policy changes happen in the CLI.

## How it's enforced (and why a caller can't skip it)

Policies are **compiled into the key wraps**, not checked by a flag:

- **One factor.** A `yubikey` file's key is wrapped only to the YubiKey recipients and the recovery code. There is no Secure Enclave wrap, so Touch ID cannot open it, whatever calls the code.
- **Both factors.** For `touch-id-and-yubikey` there is one wrap. Its key is derived with HKDF over *both* ECDH shared secrets (one with the Secure Enclave key, one with the YubiKey-derived key), so either factor alone cannot open it.
- **Changing a policy** re-wraps the key, which means opening it first. That needs the *current* policy's factors, so downgrading from "both" to "Touch ID" needs both.
- **`deny`** deletes every wrap except the recovery wrap.
- **Production defaults.** When a required factor isn't enrolled, `protect` and `policy` fail. They never quietly fall back to a weaker factor (PLAN §5.1). `protect` suggests a stronger policy for `.env.prod*` and `.env.live*` files.
- **Before a file changes**, `protect` proves the stored key opens *with the policy's factors*. If that proof fails, the unused key is discarded.

### YubiKey (FIDO2 hmac-secret, libfido2)

**Enrolment** is the same as `ssh-keygen -t ed25519-sk`:
1. One touch creates a non-resident ES256 credential under RP ID `franger:keys`.
2. A second touch runs an assertion with `hmac-secret`.
3. HKDF turns that 32-byte secret into a P-256 key-agreement key. Franger stores only the public half.

Results:
- Wrapping to the YubiKey needs no touch. Unwrapping needs a touch every time.
- Nothing is written to the key.

**Every unwrap is a fresh approval:**
1. **Challenge:** `SHA-256("franger/v1/approve\n<operation>\n<random nonce>")`, where the operation is what's being approved, e.g. "run npm with the secrets of ~/app".
2. **Signature checks:** Franger verifies the signature itself with CryptoKit, over authenticatorData ‖ challenge:
   - against the enrolled credential key;
   - the RP ID hash;
   - user presence;
   - user verification when the key was enrolled with `--pin`.
3. **Key check:** the derived key must match the enrolled recipient. Otherwise the error is "wrong key".
4. **Audit trail:** the approval is recorded (key name and whether it was PIN-verified). The challenge and the hmac-secret are never stored.

A recorded assertion can't be replayed, because it signs an old challenge (tested).

**What the challenge does and doesn't do.** The signed challenge is a verifiable record of what was approved. It does **not** bind the unlock itself to that operation. The hmac-secret uses one fixed salt, so the derived key is the same every time. A process that gets *one* touch out of you, by showing its own prompt and calling libfido2 itself, learns the secret that opens every YubiKey wrap.

That's outside the threat model (we assume no stolen touches), but it means a YubiKey touch is as strong as the trust in whatever asked for it. A per-key salt would bind each unlock to one key, but it would need a touch at wrap time too. The signature counter is read but not tracked, so a cloned authenticator wouldn't be noticed. Fresh challenges still block replay.

**UV mode is fixed at enrolment.** hmac-secret gives different outputs with and without user verification (CTAP 2.1). Each key records whether it was enrolled with a PIN, and always asserts the same way.

### Integrity of the key store

Recipients now live in a `device.json` (version 2). It holds an HMAC of the recipient list under a random **store key**, and that store key is itself wrapped to every recipient.

Anything that changes recipients or wraps a new project key must do two things first:
1. open the store key with an enrolled factor;
2. check the MAC.

**What this blocks:** an attacker quietly adding their own recipient to `device.json` so that future keys get wrapped to them. Such a store is refused (tested). A store downgraded by stripping its MAC is refused too (tested). M2-format stores (no MAC) are **refused, not upgraded**. Their recipient list and wrap labels can't be told apart from a forgery, such as one with the recovery recipient swapped for an attacker's (tested). M2 stores only ever existed in test folders; set one up again.

**Each wrap's authenticated data includes the file's policy and project path.** Editing either field in an entry's JSON makes its wraps fail to open, rather than letting a later `keys rewrap` re-wrap the key under a weaker policy (tested). Stripping the field to make the entry look like an M2 entry fails the same way. The Launcher's checks (locked, recovery code not for launches) therefore only ever see a policy that has been authenticated by a successful unwrap.

**What it doesn't block:** same-user malware replacing the *whole* key store folder. It would have its own valid store key, but none of your existing project keys would open with it, so you'd notice. Closing that gap needs a signed build with a keychain access group, planned for M5.

### Revocation and recovery

- **`keys revoke`** removes the YubiKey and every wrap that includes it. It must be approved by a *different* factor (tested: a key can't approve its own removal).
  - Files left openable only by the recovery code are listed.
  - Copies of the key store made before revocation still hold the old wraps. If the key was lost or stolen, rotate the secrets themselves; key rotation is not built yet.
- **`keys rotate-recovery-code`** has two steps, so you can never end up with no working code:
  1. **Add.** It opens every key first (and aborts if any won't open), adds the new code's wraps, then lists the new code *alongside* the old one, and shows it.
  2. **Confirm.** Only when you type the new code back does it retire the old one. Only the newest code can confirm; typing the old code can't retire the new one (tested). If the process dies or the screen is lost before you confirm, the old code still works, and `keys status` shows the rotation as pending.
- **Backup YubiKey.** Enrol it, then run `keys rewrap` with the *primary* key inserted. Enrolling with only Touch ID approval can't re-wrap YubiKey-only files, because Touch ID can't open them. Those files are reported, never silently skipped.

## Tested (PLAN §10 cases)

`Tests/FrangerSecretsTests/StrongApprovalTests.swift` has 12 tests using a software FIDO2 authenticator. It behaves like the real protocol:
- ES256 signatures over authData ‖ clientDataHash;
- hmac-secret that differs by UV mode;
- a signature counter;
- non-resident credentials.

Cases covered:
- hardware key absent or wrong (not enrolled);
- cancelled touch;
- replayed assertion;
- tampered signature;
- wrong PIN;
- missing UV when a PIN is required;
- policy downgrade without the current factors;
- revoked key;
- backup-key recovery;
- recovery-code rotation (including an unconfirmed rotation);
- an edited policy or project field;
- an M2-format store (refused);
- a recipient injected into `device.json`;
- a stripped MAC;
- M2 store upgrade;
- `run` refusing the recovery code and locked files;
- the AND policy needing both factors;
- the "either" policy not touching the YubiKey when Touch ID suffices.

The CLI was checked end to end with a throwaway store (recovery code from a file, no prompts):
- the `yubikey` policy was refused with no key enrolled;
- `deny` blocked `run` while the dev file still ran;
- after rotation the old recovery code was rejected;
- no plaintext was found in the store or the project.

Swift Testing runs tests in parallel. Creating many Secure Enclave keys at once once hung Apple's `ctkd` in a synchronous XPC call. The M3 suite therefore runs serialised, and was stable across repeated runs.

## Not tested yet: needs you, the YubiKey and Touch ID

Run `app/scripts/m3/yubikey-check.sh` (about 2 minutes). It covers:
- enrolment;
- Touch ID-only vs both-factor launches;
- a cancelled touch;
- key removed;
- recovery code refused for production;
- downgrade refused;
- revocation.

It uses a new temp folder and never your real data. Please also note how many Touch ID prompts `protect --apply` shows. One `LAContext` is reused for the whole operation, but whether the Secure Enclave re-prompts for each use is still the open M0 question.

## Not done (and why)

- **Per-session / TTL approvals** (PLAN §5.1 "per session"). These need a long-running broker holding unwrapped keys, which is the XPC broker that needs a signed build. Today every launch is a fresh approval.
- **Approval in the app.** The app's Protect sheet uses Touch ID only, so it can't protect under a YubiKey policy (it fails safely). Enrol, revoke and policy changes are CLI-only for now.
- **Secret rotation** (new Dotenvx key, re-encrypt the file). This is the proper follow-up to a revoked or lost key.
- **PIV** as an alternative to hmac-secret: not needed while FIDO2 works.
- **libfido2 is linked from Homebrew**, and only by `frangerctl`. A release must vendor and pin it (PLAN §7).
