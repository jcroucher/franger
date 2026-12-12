# Endpoint Security entitlement request

What Franger needs from Apple, and the text to submit. **Submit it yourself, signed in as the CCFuse team's Account Holder.**

## What to ask for

| Entitlement | Needs a request? | Why |
|---|---|---|
| `com.apple.developer.endpoint-security.client` | **Yes** (this form) | Native monitoring (PLAN §4.5) and the protected-files gatekeeper (§4.7) |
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

### Text to paste

```text
Franger is a local-first macOS security app for software developers, built by CCFuse. It finds exposed credentials in development projects, encrypts .env files and other sensitive data, and requires Touch ID and/or a hardware security key (YubiKey) before protected data can be used. All data stays on the Mac: there is no server component and no telemetry. It will be distributed with Developer ID, notarised, as a direct download. It complements antivirus software rather than replacing it.

Endpoint Security will be used by a single system extension with no UI, for two features:

1. Credential access monitoring (NOTIFY events: open, exec, create, rename, unlink, clone, copyfile, exit). Franger detects unexpected processes opening sensitive files: SSH keys, cloud CLI credentials, browser cookie and login stores, password manager databases and .env files. It correlates these into incidents (for example, one unfamiliar process reading several credential stores) and alerts the user. Events are filtered in memory with path-prefix rules; only matching, redacted events are stored, locally. Our working prototype, built on /usr/bin/eslogger, handles about 9,000 events per second with modest CPU use; the native client replaces it.

2. Protected files (AUTH events: open, clone, copyfile, rename, unlink, link, truncate, readdir, exec, get_task). The user chooses files or folders to protect. Franger stores them in encrypted APFS disk images and allows access only to processes the user has approved with Touch ID or a security key. Approved processes are identified by audit token, code signature and Team ID, and an approval applies to a single process instance. Every other process is denied, and the user is told. Inverted target-path muting limits AUTH events to the user's protected vaults and their image devices; exec and get_task are evaluated only for apps on the user's approved list and allowed immediately for everything else. Responses are made well within the message deadline; ordinary system activity is never delayed.

Why Endpoint Security is required: no other supported API can identify the process opening a file and allow or deny the open before it happens. FSEvents and file coordination can neither identify the caller nor block access. Without per-process authorisation, an unlocked vault is readable by every process running as the user, which is exactly how infostealer malware takes developer credentials.
```

## After submitting

- Note any request ID shown after submission: there may be no confirmation email.
- The reply (approval with usage instructions, or a denial) goes by email to the Apple ID that submitted the request. Timing varies from weeks to many months.
- Meanwhile, development continues with eslogger (monitoring) and a disposable VM with SIP disabled (AUTH spike, PLAN §4.7).
- When it's approved: choose and register the bundle IDs (app, plus `<app id>.es-extension`), add the entitlement to the extension's App ID, create a Developer ID provisioning profile containing it, and sign the extension with it. Then record the outcome in PLAN §11.
