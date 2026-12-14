# Remote approval: signing on a paired device (prototype)

Status: **prototype, disabled.** The protocol and its checks are in
`app/Sources/FrangerAgent/RemoteSigning.swift`, with a simulated companion in the tests
(`RemoteSigningTests`). Nothing in the app or CLI turns it on: `RemoteSigning.isEnabled` is `false`, and no
transport or companion app exists yet.

## The problem

You drive your Mac from an iPad (Screens, or similar) and run `ssh` or `git push` on the Mac. You want each
signature approved on the device in your hand, with Face ID, and the key not on the Mac at all.

A generic "approve?" push isn't enough: it approves whatever the Mac says, and a compromised Mac can say
anything. The device has to **make the signature itself**, over data it has checked.

## Design

- **Keys.** The companion makes its own SSH key in its Secure Enclave (P-256), usable only with Face ID or
  Touch ID. That public key is added to servers and Git hosts like any other. The Mac never holds it.
- **Pairing.** The Mac shows a QR code with its public identity (a signing key and a key-agreement key) and a
  random 128-bit one-time code. The companion scans it and sends its identity, name and SSH public key,
  with an HMAC over the whole exchange keyed by the code. The Mac checks it and answers with its own HMAC,
  so each side proves it saw the code. A changed key or name breaks the proof. A code works once, for
  5 minutes, with at most 3 attempts.
- **Messages.** Each message is encrypted to the recipient's key-agreement key (ephemeral ECDH, HKDF,
  ChaCha20-Poly1305) and signed by the sender's identity key. Both ids are in the authenticated header.
  Only the recipient can read a message, and it can come only from a paired, unrevoked peer.
- **A signing request** carries:
  - a random id and a 32-byte nonce;
  - created and expiry times (at most 60 s apart, with 30 s of clock skew allowed);
  - the key's fingerprint;
  - **the exact data to sign**;
  - the session binding: the server's host key, the session id and the server's signature over it, from
    `session-bind@openssh.com`.
- **The companion decides for itself.** It:
  - verifies the server's signature over the session;
  - checks that a login request's data is for that session;
  - works out the purpose from the data: a login as some user, or a file or commit signature with its namespace.

  It shows that, plus the Mac's name and the program the Mac *reports*, labelled as reported. Data that is
  neither a login nor a file signature is refused. It signs only after approval.
- **The Mac checks the answer** before giving it to ssh. The answer must:
  - come from the paired device;
  - match the request id and nonce;
  - arrive within the expiry;
  - carry the hash of the same data;
  - carry a signature that verifies against the device's key over that data.
- **Fail closed.**
  - No answer in time (offline, locked, ignored) means no signature, and the Mac sends a cancel so a late
    delivery is refused.
  - There's no fallback to a password or a local key.
  - Replays are refused by request id.
  - Revocation works from either side.
- **Policy still applies first.** Franger's agent policy (forwarding, allowed servers and programs, lockdown)
  runs on the Mac before anything is sent. For remote keys the Mac shouldn't also ask: set approval to
  "never ask" for them, because the device asks.

## Tested (simulated companion)

- Pairing:
  - pairing and signing;
  - a wrong code, and too many attempts;
  - an expired offer, and reusing a used one;
  - a swapped SSH key in transit, and a forged confirmation.
- Login scope taken from a verified binding:
  - a forged server signature is refused;
  - data for another session is refused;
  - data that isn't SSH is refused.
- Denial, offline (fails and cancels; a late delivery is refused), and revocation on the Mac or the device.
- Replays, stale requests, an unpaired Mac, and the wrong device answering.
- Tampered ciphertext, and a genuine answer to a different request (payload mismatch).

## Before this can be enabled

1. **A companion app** (iOS/iPadOS):
   - Secure Enclave key with `.biometryCurrentSet` or `.userPresence`;
   - QR pairing;
   - a clear approval screen.

   The protocol core (`CompanionCore`) is platform-neutral Swift and should move into a shared package.
2. **Transport.** Bonjour on the local network, or a relay for when the devices aren't together. Messages
   are end-to-end encrypted as above, so the relay sees only sizes and timing. Tailscale is an option, not a
   requirement.
3. **Waking the device.** iOS background execution and notification limits: a notification wakes the user,
   and the app must be in the foreground to sign. Validate the latency.
4. **The Mac's identity** should live in its Secure Enclave and the keychain (needs the signed release, M5).
   In this prototype it's a software key.
5. **A security review** of the protocol and of the companion's approval screen.

## Not in scope here

- **Blocking or killing processes that read SSH keys** (prevention, not detection). That needs Endpoint
  Security AUTH events: Apple's entitlement (M6), then the enforcement work in M8. Until then Franger
  detects and responds; it doesn't block.
