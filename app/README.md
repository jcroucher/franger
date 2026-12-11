# Franger app (M1 — read-only preview)

```sh
scripts/build-app.sh          # → build/Franger.app (ad-hoc signed)
open build/Franger.app
swift run frangerctl scan ~/Projects   # same scan, text output
swift test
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
- Touch ID and YubiKey detection.

**Guarantees:** read-only, no network, and secret values are never displayed or stored. Only variable names, locations and counts are kept.

**Placeholders:** Live Monitor and History (M4), and enrolment and policy enforcement (M3). They describe what's coming and show no fake data.

`scripts/make-icon.swift` regenerates `Resources/AppIcon.icns`. Setting `FRANGER_SNAPSHOT_DIR=/dir` and running the binary directly writes PNGs of every screen, for UI review without Screen Recording permission.
