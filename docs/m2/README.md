# M2 — Protected projects

Status: **stage 1 done** (format, key custody, migration, launcher, CLI).

The goal comes from PLAN §9: compatible test projects run without plaintext env files or keys on disk. That now works for a synthetic Node project.

## What exists

| Part | Where | Notes |
|---|---|---|
| Dotenvx value format | `FrangerSecrets/Dotenvx.swift` | Native Swift ([dotenvx.md](../m0/dotenvx.md) option b): secp256k1 ECIES, HKDF-SHA256, AES-256-GCM with a 16-byte nonce. Reads classic `encrypted:` and v3 `DOTENV-CIPHERTEXT-3-SECP256K1-…` values; writes classic. Uses `swift-secp256k1` **0.25.1, pinned exactly** (MIT, wraps bitcoin-core/secp256k1). |
| `.env` documents | `DotenvDocument.swift` | dotenv's `LINE` grammar (ASCII `\w`). Encrypts in place, keeping comments, order, quotes and shebang, and adds the `DOTENV_PUBLIC_KEY…` header. It never runs `$(…)` or expands `${…}`. |
| Key custody | `KeyStore.swift` | Each env file's private key is wrapped separately to two recipients: a **Secure Enclave** key (Touch ID, `biometryAny`, no password fallback) and an offline **recovery code** (160 bits). Wrapping uses P-256 ECDH, HKDF-SHA256 and AES-GCM, authenticated with the entry id, file and public key. |
| Migration | `Protect.swift` | Preview first, then `--apply`. Imports `.env.keys`, and can remove the file once every key in it is held. |
| Launcher | `Launcher.swift` | Decrypts in Franger's process, then `posix_spawnp` with an explicit environment. No shell. |
| CLI | `frangerctl keys init/status`, `protect`, `run` | See `app/README.md`. |

## Safety properties (each covered by tests)

**Format and keys**
- Matches an independent implementation. Test vectors come from `scripts/oracle/dotenvx-vectors.py`, a pure-Python EC implementation that shares no code with the Swift one.
- Private keys are never written to `.env.keys`, the `dotenvx` keychain service or any environment variable, so upstream `dotenvx` finds no key.
- The child process never receives `DOTENV_PRIVATE_KEY*`, `DOTENV_KEY` or `FRANGER_*` variables, even if the parent has them.
- Key store files are 0600 inside a 0700 folder and hold only wrapped keys. Tests check them for the raw key in hex, base64 and raw bytes, and for the recovery code.
- A wrapped key moved onto another entry fails to unwrap. A wrong recovery code fails.
- **A key is only used for the project and file it was created for.** The public key in an env file is attacker-editable. Without this rule, a planted `.env` could name another project's key and carry its ciphertexts, and a Touch ID prompt for the wrong project would decrypt them. Both `run` and `protect` refuse such a file. The Touch ID reason names the project path. A project that moves needs re-linking (not built yet).

**Migration**
- Preview changes nothing.
- The key is stored, and proven to unwrap with the user's factor, **before** the env file changes.
- The new text is decrypted again in memory and must reproduce exactly the original values, or nothing is written.
- The write is atomic (temp file, `F_FULLFSYNC`, rename) and keeps the file mode.
- A file that changed after the preview is left alone.
- `$(…)` and unparseable lines block migration, because dotenvx would execute or skip them and Franger would behave differently.
- Variable references, unusual escapes and `#` in unquoted values produce warnings.
- Symlinks, other users' files, hard-linked files, files over 1 MB and paths outside the project are refused.

**Running**
- The command runs without a shell. Values are passed literally.
- The existing environment wins over file values, and the first file wins over later ones, as in dotenvx. Overridden names are reported.
- The child's exit status is returned unchanged; a child killed by a signal gives 128 + the signal number.

## How it was tested without touching anything real

- Unit tests use temporary folders and a Secure Enclave key **without** a biometry requirement, so no Touch ID prompt appears. That variant is reachable only from tests; the CLI always requires Touch ID.
- The CLI end-to-end run used `FRANGER_DATA_DIR` in the session scratchpad, a synthetic Node project and `--recovery-code-file`. No real project, keychain item or YubiKey was touched, and the real data folder `~/Library/Application Support/Franger` was not created.

## Not done yet (next stages)

1. **App UI**: the Protect Project… sheet exists (key setup with a one-time recovery code, preview, Encrypt with Touch ID). Still missing: run presets, re-linking moved projects, showing which projects Franger holds keys for.
2. **Separate broker process.** Decryption currently happens inside `frangerctl`/the app. PLAN §5.3 wants an XPC broker that checks callers' code signatures. That needs signed builds (M5 signing can be pulled forward for this).
3. **Keychain storage.** Wrapped blobs move into the data-protection keychain under a Franger access group once the app is signed. This changes where they live, not what protects them.
4. **FIDO2/YubiKey recipient.** This waits for the `fido2-spike enroll/test` results on real hardware, then becomes a third recipient. M3 adds policy: which factor for which project or environment, and combined factors.
5. **Framework compatibility** (PLAN §10): Rails, Laravel, Next.js and Docker Compose fixtures. Docker Compose reads `.env` itself, so it needs `run -- docker compose …` to pass variables through, and that must be checked.
6. **Upstream cross-check.** Decrypt files written by real dotenvx v2.38.2 and v3 in an isolated CI job, in both directions. Vectors so far come from the independent oracle only.
7. **Monorepos.** `protect` handles top-level env files by default; nested ones need `--file sub/dir/.env`.
8. **Migration duty** ([dotenvx.md](../m0/dotenvx.md) §6b): find `dotenvx` keychain items and 1Password/Bitwarden/Armor references, which remain upstream bypasses until removed.
9. **Run audit trail**: record each `run` (project, command name, variable count) in the history database.

## Known limitations

- Once a program has secrets in its environment, it and everything it starts can read them. Franger controls the hand-off, not what happens after.
- Plaintext from before migration may survive in APFS snapshots, Time Machine and git history. `protect` says so; rotate anything that was committed.
- Touch ID uses `biometryAny`: adding a fingerprint keeps access, and removing all fingerprints needs the recovery code.
- `SecretBytes` wipes its own buffer, but Swift and CryptoKit may make short-lived copies. Values in the child's environment are plaintext by design.
