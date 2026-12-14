# SSH keys: spares and recovery

Keys that can't be copied can't be backed up either: that's how they protect you. A Secure Enclave key
belongs to one Mac, and a YubiKey key belongs to one YubiKey. Plan for losing either before it happens.

## Keep a second way in

For every server and Git host you depend on, have **two** keys that work:

1. **Your everyday key:** a Secure Enclave key in Franger's agent, or a YubiKey (`ed25519-sk`).
2. **A spare that lives somewhere else.** Any of these works:
   - a second YubiKey, kept somewhere safe away from your laptop;
   - a key on another computer you trust;
   - an Ed25519 key file with a strong passphrase, kept offline (an encrypted disk image or a USB stick in
     a drawer). Never keep it in `~/.ssh` on the everyday Mac.

Add both public keys everywhere. Franger's key replacement guide ("Replace This Key") lists the places the
settings name, and lets you add others.

## Things to set up beforehand

- **GitHub, GitLab, Bitbucket:** keep two-factor recovery codes, and a second security key, somewhere other
  than the laptop. SSH keys can always be replaced from the website once you can sign in.
- **Servers:** keep a way in that doesn't depend on your laptop: the provider's web console, a second
  admin's account, or the spare key above.
- **Secure Enclave keys:** these can't be exported or moved to a new Mac. When you replace the Mac, make new
  keys on it, add them everywhere, then delete the old ones. They stop working anyway when the old Mac is
  erased.
- **YubiKey PIN:** if you set a FIDO2 PIN, store it in your password manager. Too many wrong PINs block the key.

## If a key is lost or stolen

1. **Lock it down.** For a key in Franger's agent: Credentials → SSH → Franger SSH agent → Lock Down. That
   stops all signing until you resume. For a key in another agent, remove it from that agent (`ssh-add -D`
   for the macOS agent).
2. **Remove its public key everywhere it was trusted:** each server's `~/.ssh/authorized_keys`, and the
   SSH key settings at each Git host. Use your spare key to log in.
3. **Make a replacement** and add it everywhere. Franger's key replacement guide tracks each place.
4. **Check the logs.** `frangerctl agent log` shows every signature Franger's agent made. Git hosts list
   recent SSH key use, and servers log logins (`/var/log/auth.log` or `journalctl -u ssh`).

A Secure Enclave key can't be copied off a stolen Mac. The Enclave won't sign without the Mac being unlocked,
and keys set to "Touch ID every use" also need your fingerprint or password each time. A stolen YubiKey
without its PIN is similarly limited. Still remove both everywhere: it's quick, and it doesn't depend on
those protections holding.
