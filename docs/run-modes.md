# Run modes

Franger runs in one of three modes. The app shows which one is in effect (Settings › How Franger is running) and what each feature does in it. The mode is decided by what is actually running, not by a setting. PLAN §7.1 has the design.

| | Full | Developer | Reduced |
|---|---|---|---|
| Who it's for | Everyone using the signed release | People building from source who want everything, on a test Mac or VM | Anyone, with nothing to set up |
| Needs | The CCFuse-signed release with Apple's Endpoint Security entitlement | A source build with `--developer-mode`, and **SIP turned off** | Nothing (eslogger and sudo for monitoring) |
| Monitoring | Native client, in the background | Native client (`franger-es`) | Apple's `eslogger`, started from Terminal |
| Blocking (stealer rules, protected files, credential firewall) | Yes (M6–M8) | Yes (M6–M8) | Warns only |
| Everything else (scans, audit, encrypted env files, Touch ID/YubiKey, safe installs) | Yes | Yes | Yes |

The native client is the same code in both of the first two modes. Only how macOS allows it to run differs.

## Full mode

For the build signed with CCFuse's Developer ID (`scripts/build-app.sh --sign`), which carries Apple's Endpoint Security entitlement:

1. Put Franger in your Applications folder and open it from there. macOS only installs system extensions for apps in Applications.
2. Open **Live Monitor** and click **Install the extension**. macOS asks you to allow it once: System Settings › General › Login Items & Extensions › Endpoint Security Extensions.
3. Give **Franger Endpoint Security** Full Disk Access when Live Monitor asks (System Settings › Privacy & Security › Full Disk Access).

After that, monitoring runs in the background whenever Franger is open. There's no Terminal command and no admin password. The switch on Live Monitor turns it off.

How the parts fit:

- macOS runs the extension as root from a folder only it can change (`/Library/SystemExtensions`). It holds no keys, writes nothing to disk and has no UI. It serves one private XPC service, and only to Franger's own app and `frangerctl` signed by CCFuse (team `W6G9R6W5R8`). XPC checks the signature on every message.
- The app starts `frangerctl monitor --native`, which runs as you, subscribes for your home folder and keeps the database, as in the other modes. The extension checks that the home folder is yours. It leaves out any watched folder that isn't in your home or owned by you. It passes on only events about your files, plus the process starts and file creations of programs running as you. Another account on the same Mac never sees what you run.
- You can also run `frangerctl monitor --native` from a terminal yourself. Only one monitor runs per data folder, so stop the app's first (the Live Monitor switch).
- The extension logs to the unified log, without paths: `log stream --predicate 'subsystem == "com.shincro.franger.es"'`.

## Developer mode (from source, SIP off)

macOS only lets a binary use Endpoint Security if Apple's provisioning profile allows it, unless System Integrity Protection is off. **Turning SIP off makes the whole Mac easier for malware with admin access to take over**, so use a test Mac or a virtual machine. Franger's System Audit keeps flagging SIP as off: that is deliberate, it's still true.

Checked on 12 Dec 2026: with SIP **on**, macOS kills a self-signed `franger-es` that claims the entitlement as soon as it starts (exit 137). Whether SIP off alone is enough on macOS 27, or the AMFI boot argument below is also needed, is checked in the VM spike (PLAN §10).

1. **Turn SIP off** (on the test Mac or VM). Start up in macOS Recovery (hold the power button on Apple silicon), open Terminal from the Utilities menu, run `csrutil disable`, restart.
2. **Build with the entitlement claim:**
   ```sh
   cd app && scripts/build-app.sh --developer-mode
   ```
3. **Install the client where only root can change it.** `sudo` must never run a file your user account can write: any program running as you could swap it and get root. So copy your build, once, into a root-owned folder. Franger refuses to run as root from anywhere else, and the app only offers the `sudo` command once this copy exists.
   ```sh
   sudo /usr/bin/install -o root -g wheel -m 755 build/Franger.app/Contents/MacOS/franger-es \
     /Library/PrivilegedHelperTools/com.shincro.franger.es
   ```
   Only install a build you made yourself, and reinstall after each rebuild.
4. **Check it can run.** In a terminal that has Full Disk Access:
   ```sh
   sudo /Library/PrivilegedHelperTools/com.shincro.franger.es probe
   ```
   `"status":"available"` means it's ready. If you see `not-entitled`, or the command is killed straight away, also set `sudo nvram boot-args="amfi_get_out_of_my_way=1"` and restart. This weakens code-signing enforcement further: VMs only.
5. **Start monitoring.** The app's Live Monitor page shows this command with the right paths, with a Copy button:
   ```sh
   sudo /Library/PrivilegedHelperTools/com.shincro.franger.es stream --home "$HOME" \
     --data "$HOME/Library/Application Support/Franger" \
     | build/Franger.app/Contents/MacOS/frangerctl monitor --native-stdin
   ```
   `franger-es` runs as root and only reports events, pre-filtered with Franger's rules. `frangerctl` runs as you, and keeps the database.
6. **To go back:** stop it with Ctrl-C; remove the client with `sudo rm /Library/PrivilegedHelperTools/com.shincro.franger.es`; re-enable SIP from Recovery with `csrutil enable` (and `sudo nvram -d boot-args` if you set it).

## Reduced mode

Nothing to set up for scanning, encryption, approvals and the audit. For monitoring, run the command from the Live Monitor page in a terminal that has Full Disk Access:

```sh
sudo /usr/bin/eslogger open exec create rename unlink clone copyfile --format json | frangerctl monitor --stdin
```

Only Apple's signed `eslogger` runs as root. Franger sees opens after they happen and warns; it can't block anything. Protected files (M7) are encrypted while locked, but any app can read them while they're unlocked.

## Checking which mode you're in

- The app: Settings › How Franger is running, or the line at the top of Live Monitor.
- `franger-es probe` (as yourself, or the installed copy with sudo): whether the native client could run here, and why not.
- `frangerctl monitor status`: which backend (`provider eslogger` or `provider endpoint-security`) last ran.
