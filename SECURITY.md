# Security policy

Franger is pre-release. Its privileged boundaries haven't had an independent human review yet, so don't rely on it as your only protection.

## Reporting a vulnerability

Please report it privately, not in a public issue: open the repository's **Security** tab and choose **Report a vulnerability**, or go to <https://github.com/jcroucher/franger/security/advisories/new>.

Include:
- what an attacker could do, and what access they need first;
- steps to reproduce it, as text;
- the commit, macOS version and run mode (full, developer or reduced).

Don't send real credentials or live malware. Describe a sample project rather than attaching something that has to be run.

Franger is maintained by one person, so there's no guaranteed response time and no bug bounty. Please allow reasonable time for a fix before publishing details.

## Supported versions

Only the latest commit on `main`. There are no signed releases yet. **Any download offered as a ready-made Franger app isn't from this project.**

## Known limits

[PLAN.md](PLAN.md) has the threat model, and [docs/m5/security-review.md](docs/m5/security-review.md) lists known limits. Ways around those that aren't already described are worth reporting.
