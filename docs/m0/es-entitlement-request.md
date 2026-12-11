# M0 — Endpoint Security entitlement request (draft)

Not needed for M1 (read-only MVP) or the eslogger prototype (M4). Needed for M6 (native ES extension). Apple's review can take weeks, which is why PLAN.md schedules the request in M0.

## Prerequisites

- A **paid** Apple Developer Program membership. This machine has two Apple Development identities. Confirm which team is paid; a free Personal Team cannot request managed capabilities.
- A bundle ID for the system extension, e.g. `dev.franger.monitor` (placeholder; pick the real reverse-DNS prefix you control).
- Apple's request form: at the time of writing it is reached from the ES entitlement documentation page (PLAN.md section 12) → "request the entitlement". **Verify the current URL before submitting.**

## Draft answers

**App name:** Franger

**Description of the product:**
Franger is an open-source macOS security tool for software developers. It protects development credentials (environment files, SSH keys, cloud CLI credentials, browser credential stores) and audits the local machine for security risks. Everything runs locally; no event data leaves the device.

**Why Endpoint Security is required:**
Franger watches for unexpected processes opening credential files, a common behaviour of infostealer malware and malicious package dependencies. It needs `ES_EVENT_TYPE_NOTIFY_OPEN` and `ES_EVENT_TYPE_NOTIFY_EXEC` (later `AUTH_OPEN` for a small, user-configured set of protected files) with process signing information, so it can tell a developer which process accessed which credential and whether that is unusual. The current prototype uses `/usr/bin/eslogger`, which is a diagnostic tool without a stable output format and cannot perform authorisation.

**Events planned:** NOTIFY_EXEC, NOTIFY_OPEN, NOTIFY_CLOSE (modified flag), NOTIFY_RENAME, NOTIFY_UNLINK. Later, opt-in AUTH_OPEN, limited to user-selected protected paths with muting so the impact on other files stays minimal.

**Distribution:** Developer ID, notarised, open source (licence TBD).

## Status

- [ ] Confirm paid team and bundle ID
- [ ] Submit request (date: ____)
- [ ] Outcome
