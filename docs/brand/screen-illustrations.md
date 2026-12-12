# Screen illustrations: prompts

Each screen shows an illustration in the top-right of its header, once one has been added.

How to add one:
1. Convert it to WebP and save it as `app/Resources/Brand/screen-<key>.webp`, using the keys below:
   `cwebp -q 90 -alpha_q 100 -m 6 image.png -o screen-<key>.webp`.
2. From `app/`, run `swift scripts/make-brand-assets.swift`.
3. Rebuild the app.

The app trims each illustration, scales it down and fades its edges.

For consistency, attach `app/Resources/Brand/franger-hero-scanning.webp` (export it to PNG first if GPT won't take WebP) to GPT as the style reference with every prompt, and start each prompt with the shared style block.

## Shared style (paste before each prompt)

> Use the attached image as the style and character reference. Same mascot: the glossy, translucent, pale-blue character with a dark navy trench coat, a narrowed suspicious eye and a pink magnifying glass. Same rendering: soft 3D, glossy, rounded, bold dark outlines, and neon glow in teal (#40D9CC), blue (#3D6BFA), violet (#A64DF2) and pink (#F5457A), on a deep navy mood. Floating frosted-glass UI cards around the character.
>
> Square 1254×1254, centred, with plenty of empty space around the subject. Transparent background with no dark halo or backdrop behind the subject. No text, except tiny labels written in the prompt. No real brand logos: no Apple logo, no YubiKey or Yubico logo, no GitHub, AWS or other company marks. Use generic shapes instead.

## Prompts

| File (`.webp` in the repo) | Screen | Prompt |
|---|---|---|
| `screen-projects.webp` | Projects | The mascot as a librarian-detective sorting a shelf of glowing project folders. Each folder has a small generic language badge (a hexagon, a gem, a crab, an elephant). One folder has a little `.env` tag sticking out and glowing orange. |
| `screen-secrets.webp` | Secrets | The mascot leaning over a long scroll of code lines, magnifying glass held up to one line where a glowing golden key is hidden among the text. Other lines show masked `••••` values. A small orange warning triangle floats above the key. |
| `screen-monitor.webp` | Live Monitor | The mascot at a round radar console with a sweeping teal beam. Around the radar, file cards orbit: a key card labelled `SSH`, a cloud card with a key, an `.env` card. Green pulse/heartbeat lines connect them. One card is flagged with a small pink alert dot. |
| `screen-audit.webp` | System Audit | The mascot holding a clipboard checklist with green ticks, standing beside a stylised laptop (no logo) wrapped in a glowing shield. Small floating cards show a brick wall (firewall), a padlock on a disk (encryption) and a refresh arrow (updates). One card has an amber warning tick. |
| `screen-history.webp` | History | The mascot walking along a glowing timeline path that curves into the distance. Snapshot cards stand at points along the path, each with a tiny chart. An hourglass and a small calendar float nearby. |
| `screen-components.webp` | Trusted Components | The mascot inspecting cardboard parcels moving along a short glowing conveyor belt. Each parcel carries a wax seal with a green tick. One parcel is open, with the magnifying glass held over it. |
| `screen-authentication.webp` | Authentication | The mascot standing guard at a round vault door. It holds up a glowing fingerprint pad in one hand and a generic small USB hardware security key (plain, with a gold contact disc, no logo) in the other. The two factors link to the vault lock with light beams. |
| `screen-settings.webp` | Settings | The mascot relaxed, tinkering with a large glowing gear with a small wrench. Floating cards show a toggle switch, a folder with a plus sign, and an eye with a slash (privacy). |

The Overview already uses `franger-hero-scanning.webp` and `franger-hero-protected.webp`.
