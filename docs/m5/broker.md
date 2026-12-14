# Session broker (M5)

Status: the decision core is built and tested (`app/Sources/FrangerBroker`, `BrokerTests`). The XPC service
around it, and moving today's direct approvals (the secrets launcher, revealing, turning monitoring off) onto
it, come with the signed release.

## Why a broker

Today the app and `frangerctl` each ask for Touch ID or the YubiKey and then act. A broker in the login
session holds that logic in one place:

- approvals can be per session, not just per use;
- what was approved is exactly what gets done;
- every decision lands in one log.

## Flow

1. **Request.** The caller names the exact action:
   - *launch* `node` (code hash `…`) with `API_KEY, DATABASE_URL` of `/p/app`;
   - *reveal* one item;
   - *export* a project;
   - *change* a policy;
   - *turn off* monitoring;
   - *unlock* a vault.
2. **Caller identity.** It comes from the XPC connection's audit token and the caller's code signature
   (`PeerIdentity`). A release accepts only callers whose signature chains to Apple with Franger's team.
   Developer builds (ad-hoc signed) are bound to their exact code hash, and only when the build allows it.
   A PID or path is never enough.
3. **Challenge.** A fresh nonce, bound to the action's digest, the caller and the scope, valid for 60 seconds
   and usable once.
4. **Approval.** The factor the action needs (PLAN §6 table) answers the challenge: a Touch ID prompt
   showing the action, or a YubiKey assertion over the challenge bytes. A wrong program answering, an expired
   challenge or a denial gives nothing.
5. **Grant.** It's for that action and that caller only.
   - Single-use, or a session of up to 8 hours where the policy allows it.
   - Revealing, exporting and turning monitoring off are always single-use.
   - Item lists are compared as sets.
   - A different executable hash, an extra item or another caller is refused.
6. **Evidence.** Each step is logged: caller, action by names only, event, reason. No values reach the broker
   log. `broker-log.jsonl`, 600.
7. **Revocation.** Screen lock, sleep, a policy change or lockdown drops every session grant and pending
   challenge.

## Still to build

- **The XPC service.** A launch agent (`SMAppService.agent`) with a Mach service, and
  `NSXPCConnection.setCodeSigningRequirement` on both sides, so the app, `frangerctl` and the broker each
  check the others' Developer ID team. This needs Developer ID signing.
- **Moving the secrets launcher onto grants.** The launcher asks the broker for a launch grant and redeems it
  just before `posix_spawn`. Secrets are released only to that spawn.
  - The broker checks the executable's hash when it issues the challenge and again at redeem. macOS has no
    `fexecve`, so a small window remains between redeem and spawn. The launcher should close it by:
    - hashing through an `O_NOFOLLOW` descriptor and checking the descriptor's dev and inode against the path
      right before spawning;
    - for signed programs, also binding to the code signature (cdhash), which the kernel enforces at exec.
- **Request validation.** Requests that can't be shown in full are refused, not shortened:
  - paths must be canonical (equal to their realpath) and at most 1024 bytes;
  - names must be plain identifiers;
  - at most 200 secrets.
- **Moving approvals for revealing and turning off monitoring** onto the broker.
- **An independent review** of the broker and its XPC boundary before release (PLAN M5 exit criteria).
