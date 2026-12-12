# Franger app (M1 — read-only preview)

```sh
scripts/build-app.sh          # → build/Franger.app (ad-hoc signed)
open build/Franger.app
swift run frangerctl scan ~/Projects            # same scan, text output
swift run frangerctl scan --record ~/Projects   # …and save it to history
swift test

# M2 — protected projects (see docs/m2/README.md)
swift run frangerctl keys init                        # Secure Enclave key + one-time recovery code
swift run frangerctl protect ~/Projects/app           # preview; add --apply to encrypt
swift run frangerctl run --project ~/Projects/app -- npm run dev   # Touch ID, then run with the values
sudo /usr/bin/eslogger open exec create rename unlink clone copyfile --format json \
  | swift run frangerctl monitor --stdin             # live monitor, reduced mode (terminal needs Full Disk Access; docs/m4)
# Developer and full mode use Franger's own Endpoint Security client instead: see docs/run-modes.md
swift run franger-es probe                           # can this Mac run the native client? (as root, only the installed copy runs)
swift run frangerctl monitor status                  # health, coverage gaps, incidents
```

**What works:**
- System audit: SIP, FileVault, Gatekeeper, firewall, stealth mode, SSH, Screen Sharing and update settings.
- Network services listening on all interfaces.
- Launch agent and daemon inventory.
- Project discovery and `.env` inventory in folders you choose:
  - encrypted, plaintext or `.env.keys`;
  - whether the file is committed to git (found by reading `.git/index`, never by running git);
  - `$(…)` command substitution;
  - file permissions.
- Secrets in other project files, using Gitleaks, which ships inside Franger.app (`scripts/vendor.sh` bundles a pinned, SHA-256-checked release; `swift run` falls back to a Homebrew copy):
  - pinned config, redaction on, inline `gitleaks:allow` ignored, no symlinks followed;
  - the whole report is discarded if any value comes back unredacted;
  - current files only — git history isn't scanned yet, because that means running git in untrusted repos.
- History: every app scan is saved to a local SQLite database (`~/Library/Application Support/Franger`, owner-only) with
  findings and snapshots of settings, launch items, exposed listeners and projects. The History screen shows what's
  new, resolved or changed. Something a scan couldn't check is never marked resolved. Kept for a year.
- Touch ID and YubiKey detection.

**Guarantees:** read-only towards your projects and system, no network, and secret values are never displayed or stored. Only variable names, locations, rule names and counts are kept.

**Placeholders:** Live Monitor (M4), and enrolment and policy enforcement (M3). They describe what's coming and show no fake data.

`scripts/make-icon.swift` regenerates `Resources/AppIcon.icns`. Setting `FRANGER_SNAPSHOT_DIR=/dir` and running the binary directly writes PNGs of every screen, for UI review without Screen Recording permission. Snapshot runs don't write history unless `FRANGER_DATA_DIR` points them at a separate folder.
