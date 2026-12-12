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

1. Decide the bundle IDs and register them in Certificates, Identifiers & Profiles:
   - app: `dev.franger.app` (what the build uses today), or a CCFuse-owned ID such as `com.ccfuse.franger`;
   - extension: `<app id>.es-extension`.
   Changing them after approval means another request, so choose now.
2. Have the CCFuse Team ID ready (Membership details).
3. Optional but helpful: a public page or repo describing Franger. There is none yet: the repo is local only.

## Form

Form: https://developer.apple.com/contact/request/system-extension/ (choose **Endpoint Security**). It must be submitted by the team's **Account Holder**. If it returns an error 500 or a blank page, that's a known form problem; try again later.

### Answers

**Organisation:** CCFuse · Team ID: `<TEAM ID>`

**App name:** Franger

**Bundle IDs:** `<app id>` (app), `<app id>.es-extension` (Endpoint Security system extension)

**Distribution:** Developer ID, notarised, direct download. Not the Mac App Store.

**Description of the product:**

> Franger is a local-first macOS security app for software developers. It finds exposed credentials in development projects, encrypts .env files and project data, and requires Touch ID and/or a hardware security key (YubiKey) before protected data can be used. It complements antivirus; it is not one. All data stays on the Mac: Franger has no server component and sends no telemetry.

**How Franger will use Endpoint Security:**

> Two features, both running in a single system extension with no UI.
>
> 1. Credential access monitoring (NOTIFY events: open, exec, create, rename, unlink, clone, copyfile, exit). We detect unexpected processes opening sensitive files: SSH keys, cloud CLI credentials, browser cookie and login stores, password manager databases and .env files. We correlate these into incidents (for example, one unfamiliar process reading several credential stores) and alert the user. Events are filtered in memory with path-prefix rules; only matching, redacted events are stored, locally. A working prototype built on /usr/bin/eslogger handles about 9,000 events per second with modest CPU use.
>
> 2. Protected files (AUTH events: open, clone, copyfile, rename, unlink, link, truncate, readdir, exec, get_task). The user chooses files or folders to protect. Franger stores them in encrypted APFS disk images and allows access only to processes the user has approved with Touch ID or a security key. Approval is identified by audit token, code signature and Team ID, and is tied to one process instance. Every other process is denied and the user is told. Inverted target-path muting limits AUTH events to the user's protected vaults (and their image devices); exec and get_task are evaluated only for apps on the user's approved list and answered immediately for everything else. Responses are made well within the message deadline. The only decision that waits for the user (a Touch ID prompt) concerns protected data, and it is denied rather than held if time runs short. Ordinary system activity is never delayed.
>
> Why Endpoint Security is required: no other supported API can identify the process opening a file and allow or deny the open before it happens. FSEvents and file coordination can't identify the caller or block access. Without per-process authorisation, an unlocked vault is readable by every process running as the user, which is the exact behaviour of infostealer malware we aim to stop.

**Expected users:** developers and technical professionals; initially a small group, then a public release.

**Contact:** `<name, email>` (filled in by you)

## After submitting

- Note the request ID shown after submission: there may be no confirmation email.
- The reply (approval with usage instructions, or a denial) goes by email to the Apple ID that submitted the request. Timing varies from weeks to many months.
- Meanwhile, development continues with eslogger (monitoring) and a disposable VM with SIP disabled (AUTH spike, PLAN §4.7).
- When it's approved: add the entitlement to the extension's App ID, create a Developer ID provisioning profile containing it, and sign the extension with it. Then record the outcome in PLAN §11.
