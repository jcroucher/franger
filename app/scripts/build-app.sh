#!/bin/zsh
# Builds Franger.app from the SwiftPM package (no Xcode project needed).
#   scripts/build-app.sh [debug|release] [--developer-mode] [--ship]   → app/build/Franger.app
#   scripts/build-app.sh --screenshots                                → app/build/Franger-Screenshots.app
# --screenshots: compiles in demo mode (FRANGER_DEMO=1 then shows made-up Mac-level results), for README
# screenshots only. It's built separately, and normal builds don't contain demo mode at all.
# --ship: a build meant for others: the YubiKey libraries must come from pinned sources (scripts/build-deps.sh),
# never Homebrew.
# Ad-hoc signed for local use, unless --sign.
#
# --sign: signs with CCFuse's Developer ID (team W6G9R6W5R8) and the hardened runtime, and packages the Endpoint
# Security client as a system extension with Apple's provisioning profile, so it runs with SIP on. Needs the
# "Developer ID Application: CCFUSE PTY LTD" identity in your keychain and both profiles in FRANGER_SIGNING_DIR
# (default ~/keystores). --check-signing checks those and exits.
#
# --notarize: --sign, then sends the app to Apple's notary service and staples the ticket. macOS only installs a
# Developer ID system extension once Apple has notarised it. Needs notarytool credentials stored in your keychain
# under the profile FRANGER_NOTARY_PROFILE (default franger-notary):
#   xcrun notarytool store-credentials franger-notary --apple-id YOU@EXAMPLE.COM --team-id W6G9R6W5R8
#
# --developer-mode signs franger-es (the native Endpoint Security client) with the entitlement claim, for Macs with
# System Integrity Protection off (docs/run-modes.md). Without it, franger-es is signed without the claim: it still
# runs, and `franger-es probe` says what this Mac would need.
set -euo pipefail
cd "${0:A:h}/.."
CONFIG=release
DEVELOPER_MODE=0
SCREENSHOTS=0
SHIP=0
SIGN=0
CHECK_ONLY=0
NOTARIZE=0
for a in "$@"; do
  case $a in
    debug|release) CONFIG=$a ;;
    --developer-mode) DEVELOPER_MODE=1 ;;
    --ship) export FRANGER_REQUIRE_SOURCE_LIBS=1; SHIP=1 ;;
    --screenshots) SCREENSHOTS=1 ;;
    --sign) SIGN=1; SHIP=1; export FRANGER_REQUIRE_SOURCE_LIBS=1 ;; # a CCFuse-signed build is always a shipping build
    --check-signing) SIGN=1; CHECK_ONLY=1 ;;
    --notarize) SIGN=1; SHIP=1; NOTARIZE=1; export FRANGER_REQUIRE_SOURCE_LIBS=1 ;;
    *) print -u2 "unknown option $a"; exit 2 ;;
  esac
done

TEAM_ID=W6G9R6W5R8
APP_ID=com.shincro.franger
ES_ID=com.shincro.franger.es
IDENTITY=
if (( SIGN )); then
  (( DEVELOPER_MODE || SCREENSHOTS )) && { print -u2 -- "--sign can't be combined with --developer-mode or --screenshots"; exit 2 }
  SIGNING_DIR=${FRANGER_SIGNING_DIR:-$HOME/keystores}
  APP_PROFILE=$SIGNING_DIR/Franger_Developer_ID.provisionprofile
  ES_PROFILE=$SIGNING_DIR/Franger_ES_Developer_ID.provisionprofile
  # The certificate's SHA-1, so a second identity with a similar name can't be picked by mistake.
  IDENTITY=$(security find-identity -v -p codesigning | awk -v t="($TEAM_ID)\"" '/"Developer ID Application: / && index($0, t) {print $2; exit}')
  [[ -n $IDENTITY ]] || { print -u2 "sign: no valid \"Developer ID Application: … ($TEAM_ID)\" identity in your keychain"; exit 2 }
  # A profile must be Apple's, for this team and bundle ID, for any Mac, unexpired, and allow the entitlement.
  check_profile() { # file bundle-id entitlement
    [[ -f $1 ]] || { print -u2 "sign: $1 not found (set FRANGER_SIGNING_DIR)"; exit 2 }
    local d=$(mktemp -d)
    security cms -D -i $1 > $d/p.plist 2>/dev/null || { print -u2 "sign: $1 isn't a signed provisioning profile"; exit 2 }
    local pb=(/usr/libexec/PlistBuddy -c)
    local team=$($pb "Print :TeamIdentifier:0" $d/p.plist 2>/dev/null)
    local appid=$($pb "Print :Entitlements:com.apple.application-identifier" $d/p.plist 2>/dev/null)
    local all=$($pb "Print :ProvisionsAllDevices" $d/p.plist 2>/dev/null)
    local ent=$($pb "Print :Entitlements:$3" $d/p.plist 2>/dev/null)
    local expiry=$(plutil -extract ExpirationDate raw -o - $d/p.plist 2>/dev/null)
    /bin/rm $d/p.plist; rmdir $d
    [[ $team == $TEAM_ID && $appid == $TEAM_ID.$2 && $all == true && $ent == true ]] \
      || { print -u2 "sign: $1 is not a Developer ID profile for $TEAM_ID.$2 allowing $3"; exit 2 }
    [[ $expiry > $(date -u +%Y-%m-%dT%H:%M:%SZ) ]] || { print -u2 "sign: $1 expired on $expiry"; exit 2 }
    print "sign: $1:t ok ($2, expires ${expiry%%T*})"
  }
  check_profile $APP_PROFILE $APP_ID com.apple.developer.system-extension.install
  check_profile $ES_PROFILE $ES_ID com.apple.developer.endpoint-security.client
  print "sign: identity $IDENTITY ($(security find-identity -v -p codesigning | grep -m1 $IDENTITY | sed 's/.*"\(.*\)"/\1/'))"
  if (( NOTARIZE )); then
    NOTARY_PROFILE=${FRANGER_NOTARY_PROFILE:-franger-notary}
    # Checks the stored credentials before a long build (asks Apple; sends nothing about the app).
    xcrun notarytool history --keychain-profile $NOTARY_PROFILE > /dev/null 2>&1 \
      || { print -u2 "notarize: no working notarytool credentials under \"$NOTARY_PROFILE\". Store them with:"
           print -u2 "  xcrun notarytool store-credentials $NOTARY_PROFILE --apple-id YOU@EXAMPLE.COM --team-id $TEAM_ID"; exit 2 }
    print "notarize: credentials ok ($NOTARY_PROFILE)"
  fi
  (( CHECK_ONLY )) && exit 0
fi

FLAGS=()
APP=build/Franger.app
if (( SCREENSHOTS )); then
  (( SHIP || DEVELOPER_MODE )) && { print -u2 -- "--screenshots builds are for README screenshots only"; exit 2 }
  FLAGS=(-Xswiftc -DFRANGER_SCREENSHOTS --scratch-path .build/screenshots)
  APP=build/Franger-Screenshots.app
fi
swift build -c $CONFIG $FLAGS --product Franger
swift build -c $CONFIG $FLAGS --product frangerctl
swift build -c $CONFIG $FLAGS --product franger-es
BINDIR=$(swift build -c $CONFIG $FLAGS --show-bin-path)
BIN=$BINDIR/Franger
CTL=$BINDIR/frangerctl

mkdir -p build
# Bundled licence files are read-only copies; make them writable so rm doesn't stop to ask.
[[ -d $APP ]] && { chmod -R u+w $APP; /bin/rm -r $APP }
mkdir -p $APP/Contents/MacOS $APP/Contents/Resources
cp $BIN $APP/Contents/MacOS/Franger
cp $CTL $APP/Contents/MacOS/frangerctl
cp $BINDIR/franger-es $APP/Contents/MacOS/franger-es
[[ -f Resources/AppIcon.icns ]] && cp Resources/AppIcon.icns $APP/Contents/Resources/
# Brand images (SwiftPM resource bundle; Bundle.module finds it in Contents/Resources).
cp -R $BINDIR/Franger_Franger.bundle $APP/Contents/Resources/

VERSION=$(git describe --tags --always 2>/dev/null || echo dev)
cat > $APP/Contents/Info.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Franger</string>
  <key>CFBundleDisplayName</key><string>Franger</string>
  <key>CFBundleIdentifier</key><string>com.shincro.franger</string>
  <key>CFBundleExecutable</key><string>Franger</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>Open source. Preview (M4).</string>
</dict>
</plist>
PLIST

# Third-party components (Gitleaks, libfido2 and its libraries), so the user has nothing to install.
VENDOR_SIGN_IDENTITY=$IDENTITY scripts/vendor.sh $APP

# frangerctl decrypts secrets, so it runs with the hardened runtime: DYLD_INSERT_LIBRARIES and similar are ignored.
# Ad-hoc builds need library validation off for their separately signed libraries (see the entitlements file);
# the Developer ID build signs everything with one team and leaves it on.
if (( SIGN )); then
  # One team signs everything, so library validation stays on (no entitlements for frangerctl).
  dev_id() { codesign --force --sign $IDENTITY --options runtime --timestamp "$@" }
  # Its identifier is one the extension accepts connections from (ExtensionLink.frangerctlID).
  dev_id -i $APP_ID.frangerctl $APP/Contents/MacOS/frangerctl
  # The copy next to the app has no entitlement (as in other builds): `franger-es probe` and developer mode use it.
  dev_id $APP/Contents/MacOS/franger-es

  # The Endpoint Security client as a system extension, with its profile. macOS copies it to a root-only folder
  # when the app activates it.
  EXT=$APP/Contents/Library/SystemExtensions/$ES_ID.systemextension
  mkdir -p $EXT/Contents/MacOS
  cp $BINDIR/franger-es $EXT/Contents/MacOS/$ES_ID
  # Commit count, then the build time: every build is newer, so macOS replaces the extension even within one commit.
  BUILD=$(git rev-list --count HEAD 2>/dev/null || echo 1).$(date +%s)
  cat > $EXT/Contents/Info.plist <<EXTPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Franger Endpoint Security</string>
  <key>CFBundleIdentifier</key><string>$ES_ID</string>
  <key>CFBundleExecutable</key><string>$ES_ID</string>
  <key>CFBundlePackageType</key><string>SYSX</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>$BUILD</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSEndpointSecurityMachServiceName</key><string>$TEAM_ID.$ES_ID.xpc</string>
  <key>NSSystemExtensionUsageDescription</key><string>Franger watches which programs open your credentials and secrets, so it can warn you and block known stealer behaviour.</string>
</dict>
</plist>
EXTPLIST
  cp $ES_PROFILE $EXT/Contents/embedded.provisionprofile
  dev_id --entitlements Resources/franger-es-release.entitlements $EXT

  cp $APP_PROFILE $APP/Contents/embedded.provisionprofile
  dev_id --entitlements Resources/Franger-release.entitlements $APP
  codesign --verify --strict --deep $APP
  if (( NOTARIZE )); then
    ZIP=build/Franger-notarize.zip
    [[ -f $ZIP ]] && /bin/rm $ZIP
    ditto -c -k --keepParent $APP $ZIP
    print "notarize: sending to Apple (usually a few minutes)…"
    if ! xcrun notarytool submit $ZIP --keychain-profile $NOTARY_PROFILE --wait --timeout 30m | tee build/notarize.txt \
       || ! grep -q "status: Accepted" build/notarize.txt; then
      ID=$(awk '/^  id: / {print $2; exit}' build/notarize.txt)
      print -u2 "notarize: Apple didn't accept it. Details: xcrun notarytool log $ID --keychain-profile $NOTARY_PROFILE"
      exit 1
    fi
    /bin/rm $ZIP
    xcrun stapler staple $APP
    spctl -a -t exec -vv $APP
    print "Built $PWD/$APP (Developer ID, team $TEAM_ID; notarised)"
  else
    print "Built $PWD/$APP (Developer ID, team $TEAM_ID; not notarised: macOS won't install its extension until it is, see --notarize)"
  fi
  exit 0
fi

codesign --force --sign - --options runtime --timestamp=none \
  --entitlements Resources/frangerctl-developer.entitlements $APP/Contents/MacOS/frangerctl
if (( DEVELOPER_MODE )); then
  if [[ "$(csrutil status 2>/dev/null)" == *"status: enabled"* ]]; then
    print -u2 "note: SIP is on here, so macOS will kill this franger-es at launch. Run the app on a Mac (or VM) with SIP off."
  fi
  codesign --force --sign - --options runtime --timestamp=none \
    --entitlements Resources/franger-es-developer.entitlements $APP/Contents/MacOS/franger-es
else
  codesign --force --sign - --options runtime --timestamp=none $APP/Contents/MacOS/franger-es
fi
codesign --force --sign - --options runtime --timestamp=none $APP
print "Built $PWD/$APP"
