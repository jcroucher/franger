# Endpoint Security entitlement request

What Franger needs from Apple, and the text to submit. **Submit it yourself, signed in as the CCFuse team's Account Holder.**

## What to ask for

| Entitlement | Needs a request? | Why |
|---|---|---|
| `com.apple.developer.endpoint-security.client` | **Yes** (this form) | Native monitoring (PLAN §5.5) and the protected-files gatekeeper (§5.3) |
| `com.apple.developer.system-extension.install` | No: enable "System Extension" on the App ID | Installs the ES extension |
| Developer ID certificate, notarisation | No | Distribution outside the App Store |

Nothing else is needed: encrypted disk images, Touch ID (LocalAuthentication) and YubiKey (USB HID) need no special entitlement.

## Before submitting

- Sign in as the CCFuse team's **Account Holder**: other roles can get "Unauthorized".
- The form doesn't ask for bundle IDs: it's tied to the team you're signed in as. After approval, you add the entitlement to the App IDs you choose.

## Form

https://developer.apple.com/contact/request/system-extension/

It has two fields:

1. **Which entitlement are you applying for?** Endpoint Security Entitlement
2. **Describe your apps and how they'll use these entitlements.** Paste the text below.

If submitting returns an error 500 or a blank page, that's a known problem with the form; try again later.

### Text to paste (the field takes about 2,000 characters; this is under 1,700)

```text
We are building a local-first macOS security app for software developers. It finds exposed credentials in projects, encrypts .env files and other sensitive data, and requires Touch ID or a hardware security key (YubiKey) before protected data is used. Everything stays on the Mac: no server, no telemetry. Distribution: Developer ID, notarised.

A single system extension with no UI will use Endpoint Security for two features:

1. Credential access monitoring (NOTIFY open, exec, create, rename, unlink, clone, copyfile). We detect unexpected processes opening SSH keys, cloud credentials, browser cookie stores, password manager databases and .env files, and alert the user. Events are filtered in memory; only matching, redacted events are stored locally. Our prototype on /usr/bin/eslogger handles about 9,000 events/s.

2. Protected files (AUTH open, clone, copyfile, rename, unlink, link, truncate, readdir, exec, get_task). The user picks files or folders to protect; we store them in encrypted APFS disk images and allow access only to processes the user approved with Touch ID or a security key, identified by audit token and code signature. All other processes are denied. Inverted path muting limits AUTH events to the protected vaults, and responses are well within the deadline, so normal system activity is not delayed.

Endpoint Security is required because no other API can identify the process opening a file and block it beforehand. Without it, an unlocked vault is readable by every process running as the user, which is how infostealers take developer credentials.
```

## After submitting

- Note any request ID shown after submission: there may be no confirmation email.
- The reply (approval with usage instructions, or a denial) goes by email to the Apple ID that submitted the request. Timing varies from weeks to many months.
- Meanwhile, development continues with eslogger (monitoring) and a disposable VM with SIP disabled (AUTH spikes, PLAN §10).
- When it's approved: choose and register the bundle IDs (app, plus `<app id>.es-extension`), add the entitlement to the extension's App ID, create a Developer ID provisioning profile containing it, and sign the extension with it. Then record the outcome in PLAN §12.
