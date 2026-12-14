# Updates (M5)

Status: the checks are built and tested (`app/Sources/FrangerCore/Updates.swift`, `UpdatesTests`). The fetcher,
the install step and the signing keys need the signed release and are not built.

## What a release publishes

`https://<update host>/franger/<channel>.json`, which contains:

- the manifest's exact bytes: product, channel, version, build number, publication and expiry times, whether
  it's a security fix, notes, and per-architecture assets (HTTPS URL, size, SHA-256);
- Ed25519 signatures over `franger-update-manifest-v1\n` + those bytes, from the update keys.

The download itself is a notarised, Developer ID-signed `Franger.app` in a zip.

## What Franger checks, in order

1. **Signatures.** Valid signatures from at least `threshold` distinct keys built into the app (proposed:
   2 of 3, kept by different people or on different hardware keys). One lost or leaked key can't publish
   an update. Rotating keys is itself a signed release.
2. **Product and channel** match.
3. **Freshness.**
   - The manifest isn't dated in the future (10 minutes of clock skew allowed).
   - It hasn't expired.
   - It's valid for at most 30 days.

   Releases republish the manifest at least weekly, so a stale mirror shows up as an error, not as "up to date".
4. **Anti-rollback and anti-freeze.**
   - The newest build number accepted so far is remembered (`update-state.json`, 600).
   - A manifest with a lower build is refused.
   - Only a build higher than the installed one is offered.
5. **The download** must have exactly the listed size and SHA-256.
6. **The app's code signature** must be valid, including nested code, for all architectures, and from
   Franger's Developer ID team (`anchor apple generic` + Developer ID OIDs + `subject.OU = <TEAM>`), checked
   by macOS. Gatekeeper and notarisation apply as usual on first launch.

Anything failing: nothing is installed, and the app says which check failed.

## Installing (to build with the signed release)

- The user approves each install. A security fix is highlighted, but nothing installs silently.
- The new app is staged next to the current one. After the checks above, it's moved into place with
  `rename`, and the old copy is kept until the new one has launched once.
- The privileged parts (system extension, launch daemon) update through macOS's own mechanisms
  (`OSSystemExtensionRequest` replacement), never by Franger writing into root-owned places.

## Not chosen

- **Sparkle.** It's mature, and EdDSA plus code-signing checks are close to this design. It doesn't do
  threshold signatures, expiry or anti-freeze, which matter for a security tool. Revisit if maintaining this
  costs more than it saves.
- **TUF.** It's the reference design for these properties. A full client is more than one app with one
  channel needs. The checks above are TUF's ideas (thresholds, expiry, rollback protection) in a single
  signed document.
