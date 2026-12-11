# M0 — Feasibility

Exit criteria (PLAN §9): document actual capabilities and threat boundaries, and choose an integration approach.

| Item | Doc | Status |
|---|---|---|
| Dotenvx: format, key storage, licence, bypass analysis | [dotenvx.md](dotenvx.md) | Done — reimplement format natively (option b); re-review v3 after 15 Dec |
| Gitleaks: invocation, redaction, symlinks, network, licence | [gitleaks.md](gitleaks.md) | Done — usable as subprocess with fixed flags + `.gitleaksignore` patch |
| Touch ID / Secure Enclave / Keychain | [auth.md](auth.md) | Touch ID + SE unwrap verified; signed-build keychain test pending |
| YubiKey FIDO2 (PIV fallback) | [auth.md](auth.md) | hmac-secret supported, spike built; `enroll` + `test` need touches |
| eslogger prototype | [eslogger.md](eslogger.md) | Live run done: 4/4 detected, 0 drops, ~64% CPU at ~8.8k events/s; idle baseline pending |
| Endpoint Security entitlement request | [es-entitlement-request.md](es-entitlement-request.md) | Draft; needs paid team + submission |

## Decisions so far

- **Licence:** open source, exact licence TBD. Dotenvx (BSD-3-Clause) and Gitleaks (MIT) are compatible with any common choice (MIT, Apache-2.0, GPL).
- **Minimum macOS:** spikes target macOS 15, which is needed for `LAContext.domainState` and the companion-device policy. Revisit in the open decision on supported macOS versions.

## Environment notes

- Toolchain: Swift 6.4.2, Xcode 27.2, macOS 27.2.1, arm64.
