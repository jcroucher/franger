# M0 — Local authentication and key storage spike

Spike: `spikes/auth` (`swift run auth-spike [status|touch|se-touch]`).
Machine: Apple Silicon, macOS 27.2.1, Touch ID, SIP on, FileVault on. Build: unsigned `swift build` binary (ad-hoc linker signature, no team ID, no entitlements).

## Results (verified 2026-12-11, unsigned build)

| Mechanism | Unsigned CLI | Notes |
|---|---|---|
| LocalAuthentication `canEvaluatePolicy` (biometrics, owner auth, companion) | Works | Touch ID detected. `domainState.biometry.stateHash` readable, so the broker can see when enrolled fingerprints change. |
| Legacy file-based login keychain | Works | Not a policy boundary. Its ACL trusts an app's path or cdhash, and any process of the same user that can prompt or is trusted can read the item. Unsuitable for broker keys. |
| Data-protection keychain, no ACL | **Fails** `-34018` | Needs entitlements (`application-identifier` / `keychain-access-groups`), and those need a provisioning profile. |
| Data-protection keychain + `.biometryCurrentSet` | **Fails** `-34018` | Same cause. |
| CryptoKit `SecureEnclave.P256.KeyAgreement` key, no ACL | Works | 284-byte opaque blob that the app stores. Restored from the blob and used to wrap and unwrap a 32-byte secret (ECDH → HKDF-SHA256 → AES-GCM). |
| SE key with `[.privateKeyUsage, .biometryCurrentSet]` | **Works** | `se-touch`: wrapped a 32-byte secret, then unwrapped it after Touch ID; the secret came back intact. A second unwrap with the same `LAContext` also succeeded. Whether that second use prompted again is not yet recorded. |
| Biometric-only `LAContext.evaluatePolicy` | **Works** | `touch`: prompt shown, approval succeeded. Cancel path not yet tested. |
| CryptoTokenKit tokens | Only `com.apple.setoken` (Secure Enclave) | YubiKey (OTP+FIDO+CCID) attached: the CCID reader and Apple's `pivtoken` driver are present, but **no token appears**. Apple's driver only exposes PIV slots that hold a key and a certificate, and this key's PIV slots are empty. Needs provisioning (ykman) before PIV can be tested. |

## What this means for the design

1. **The Secure Enclave gives real, hardware-enforced key release without any entitlements.** The broker can hold each project's Dotenvx private key wrapped to an SE P-256 key whose ACL requires `.biometryCurrentSet`. The SE then refuses to unwrap without a fresh Touch ID match. This is stronger than a UI confirmation, because even a compromised broker cannot unwrap without the user (see PLAN 5.4, "hardware-bound decryption vs broker-enforced approval").
2. **The SE blob is device-bound, not app-bound.** A same-user process that copies the blob can ask the SE to use it, which shows a Touch ID prompt with **reason text the attacker chooses**. Mitigations, to evaluate in M2/M3:
   - Store blobs in the broker's sandbox container. Since macOS 14, other apps need user consent to read another app's container data.
   - Better: store them in the data-protection keychain under a Franger-only access group, once the app is signed with a provisioning profile.
   - Always show the operation in Franger's own trusted approval UI as well as the system sheet.
3. **The data-protection keychain needs a properly signed app.** The broker must ship as a signed app or XPC service with a provisioning profile. Distributing outside the App Store with these entitlements needs a paid Apple Developer Program team and a Developer ID profile. This affects M5 and the licence/commercial decision, even for open source.
4. **`.biometryCurrentSet` invalidates keys when fingerprints change.** That is the safe default, but it makes recovery mandatory (PLAN 5.4): every project key must also be wrapped to a backup recipient such as a second YubiKey or an offline recovery key.
5. **One "recipient" abstraction can cover every factor.** SE P-256 ECDH, YubiKey PIV slot 9d ECDH (P-256 through CryptoTokenKit, no extra dependencies), and an offline recovery key all fit "wrap a 32-byte key to a P-256 recipient". Policy then becomes:
   - "Touch ID **or** YubiKey": wrap to each recipient separately.
   - "Touch ID **and** YubiKey" (PLAN 5.2 combined factors): nest the wraps.

   This is the pattern `age` uses with its plugins (`age-plugin-se`, `age-plugin-yubikey`), and those are worth reading as prior art.

## Still to test (needs hardware or a user at the keyboard)

- [x] `auth-spike touch`: biometric-only prompt works. Cancel path still to test.
- [x] `auth-spike se-touch`: SE unwrap works after Touch ID. Still to record whether a reused `LAContext` prompts again (sets the semantics of "per session" grants).
- [ ] YubiKey PIV: `ykman piv keys generate --algorithm ECCP256 9d …` plus a certificate, then `auth-spike status` should list the token key. Then extend the spike to ECDH-unwrap with the PIV key and check the PIN and touch policy prompts.
- [ ] YubiKey FIDO2: decide between AuthenticationServices security-key assertions (probably need an associated domain for the RP ID; *inferred, verify*) and libfido2 (BSD-2, talks to USB HID directly). Test `hmac-secret` as a hardware-bound key-derivation option.
- [ ] Repeat `status` from a binary signed with the Apple Development identity and a provisioning profile, to confirm the data-protection keychain works there.

## YubiKey FIDO2 `hmac-secret` (preferred over PIV)

Spike: `spikes/fido2`, which links Yubico `libfido2` 1.17.0 (BSD-2-Clause, the library OpenSSH uses for `-sk` keys). Run `swift run fido2-spike [info|enroll|test]`.

**Why FIDO2 before PIV:** enrolment works like `ssh-keygen -t ed25519-sk`: one touch creates a credential for Franger only. Nothing is stored on the key, because the credential is non-resident. PIV would need a slot, a certificate and management-key handling, and this key's PIV application is empty and still on factory defaults. PIV remains a fallback.

Verified 2026-12-11 (YubiKey 5C NFC, firmware 5.4.3):

| Check | Result |
|---|---|
| USB HID access from an unsigned process, no root, no entitlements | Works |
| `hmac-secret` extension | Supported (also `credProtect`) |
| FIDO2 PIN | **Not set** (`clientPin=false`). Only user presence (touch) is possible, not user verification. |
| Algorithms | es256, eddsa |

**Pending (needs a touch):**
- `fido2-spike enroll` (1 touch).
- `fido2-spike test` (2 touches). It derives the hmac-secret twice, wraps and unwraps a 32-byte secret, checks each assertion signature against the enrolled public key, and checks the signature is rejected for a different challenge (replay binding).

**Design notes:**
- The hmac-secret depends on the credential **and** a salt Franger chooses. Using one salt per project or environment gives independent keys from a single enrolment.
- **UV pitfall** (from the CTAP 2.1 spec; *verify*): authenticators derive hmac-secret from different internal secrets with and without user verification. A key wrapped without the PIN can't be unwrapped with it, and the reverse. Franger must record the UV mode used at wrap time, and re-wrap when the user later sets a PIN.
- "YubiKey with PIN" policies (PLAN §5.1) need the user to set a FIDO2 PIN first. Onboarding should offer that.
- This key's **PIV** application uses the default PIN, PUK and management key. If Franger ever uses PIV, onboarding must make the user change them.
- Firmware 5.4.3 PIV supports P-256 but not X25519.

## Tentative recommendation (for M0 decision)

- **Approval and key release:** use SE-wrapped keys (Touch ID) and FIDO2 hmac-secret-wrapped keys (YubiKey) through a shared recipient abstraction. Treat both as hardware-bound decryption, not just approval.
- **YubiKey:** FIDO2 `hmac-secret` through libfido2, with SSH-style enrolment and no slot provisioning. PIV through CryptoTokenKit is the fallback.
- Do not build on the legacy keychain.
