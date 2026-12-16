#!/bin/zsh
# Builds, notarises and installs Franger on this Mac, replacing the running copy.
#   scripts/install-local.sh                 build with --notarize, quit Franger, install, open
#   scripts/install-local.sh --no-notarize   sign only (faster; macOS won't install or update the extension)
#   scripts/install-local.sh --no-build      install the existing build/Franger.app
#
# 1. Builds (scripts/build-app.sh --notarize, or --sign).
# 2. Quits Franger (the monitor it started stops with it) and stops any frangerctl monitor of yours still
#    running from an earlier build, so only one writes the database.
# 3. Moves the old /Applications/Franger.app to the Trash and puts the new one in its place.
# 4. Opens it. On launch Franger sees the newer extension and asks macOS to replace it (no new approval).
#
# It never uses sudo. A `sudo eslogger` left running from Terminal is root's: it says how to stop it.
set -euo pipefail
cd "${0:A:h}/.."

BUILD=1
MODE=--notarize
for a in "$@"; do
  case $a in
    --no-notarize) MODE=--sign ;;
    --no-build) BUILD=0 ;;
    *) print -u2 "unknown option $a"; exit 2 ;;
  esac
done

APP=build/Franger.app
DEST=/Applications/Franger.app
ID=com.shincro.franger

# --- 1. Build ---------------------------------------------------------------------------------------------------
if (( BUILD )); then
  scripts/build-app.sh $MODE
fi
[[ -d $APP ]] || { print -u2 "install: $APP doesn't exist; build first"; exit 1 }
# Only install a build signed by CCFuse: the extension can't be installed otherwise.
codesign --verify --strict --deep $APP
# Captured first, not piped into grep -q: grep -q stops reading at the first match, codesign then fails on a
# closed pipe, and with pipefail the check failed on a good build.
SIG=$(codesign -dv $APP 2>&1)
[[ $SIG == *"TeamIdentifier=W6G9R6W5R8"* ]] \
  || { print -u2 "install: $APP isn't signed with CCFuse's Developer ID (build with --notarize or --sign)"; exit 1 }

# --- 2. Stop the running copy -----------------------------------------------------------------------------------
if pgrep -xq Franger; then
  print "install: quitting Franger"
  # Both bundle IDs: a copy from before the rename (dev.franger.app) ignores a quit sent to the new one.
  for id in $ID dev.franger.app; do osascript -e "tell application id \"$id\" to quit" >/dev/null 2>&1 || true; done
  for i in {1..20}; do pgrep -xq Franger || break; sleep 0.5; done
  if pgrep -xq Franger; then
    print -u2 "install: Franger didn't quit (an open sheet or dialog?). Quit it from the menu bar, then run this again with --no-build."
    exit 1
  fi
fi
# Your own frangerctl monitors (from Terminal, or an earlier build): SIGTERM, so each records a clean stop.
for pid in $(pgrep -u $UID -f "frangerctl monitor" || true); do
  print "install: stopping frangerctl monitor (pid $pid)"
  kill -TERM $pid 2>/dev/null || true
done
for i in {1..20}; do pgrep -u $UID -fq "frangerctl monitor" || break; sleep 0.5; done
if pgrep -u 0 -xq eslogger; then
  print "install: note: a root eslogger is still running from an old Terminal pipeline. Stop it with Ctrl-C in its"
  print "         Terminal window, or: sudo kill $(pgrep -u 0 -x eslogger | tr '\n' ' ')"
fi

# --- 3. Install -------------------------------------------------------------------------------------------------
STAGE=/Applications/.Franger-installing.app
[[ -e $STAGE ]] && { print -u2 "install: $STAGE is left over from an interrupted install; move it to the Trash first"; exit 1 }
ditto $APP $STAGE
if [[ -e $DEST ]]; then
  OLD=$HOME/.Trash/Franger-$(date +%Y%m%d-%H%M%S).app
  mv $DEST $OLD
  print "install: previous copy moved to the Trash ($OLD:t)"
fi
mv $STAGE $DEST
spctl -a -t exec -vv $DEST 2>&1 | sed -n 2p | sed 's/^/install: /'

# --- 4. Start ---------------------------------------------------------------------------------------------------
open $DEST
print "install: Franger is open. Live Monitor shows the extension's state; macOS asks only the first time."
