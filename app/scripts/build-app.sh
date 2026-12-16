#!/bin/zsh
# Builds Franger.app from the SwiftPM package (no Xcode project needed).
#   scripts/build-app.sh [debug|release] [--developer-mode] [--ship]   → app/build/Franger.app
#   scripts/build-app.sh --screenshots                                → app/build/Franger-Screenshots.app
# --screenshots: compiles in demo mode (FRANGER_DEMO=1 then shows made-up Mac-level results), for README
# screenshots only. It's built separately, and normal builds don't contain demo mode at all.
# --ship: a build meant for others: the YubiKey libraries must come from pinned sources (scripts/build-deps.sh),
# never Homebrew.
# Ad-hoc signed for local use. Developer ID signing + notarisation come with M5.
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
for a in "$@"; do
  case $a in
    debug|release) CONFIG=$a ;;
    --developer-mode) DEVELOPER_MODE=1 ;;
    --ship) export FRANGER_REQUIRE_SOURCE_LIBS=1; SHIP=1 ;;
    --screenshots) SCREENSHOTS=1 ;;
    *) print -u2 "unknown option $a"; exit 2 ;;
  esac
done

FLAGS=()
APP=build/Franger.app
if (( SCREENSHOTS )); then
  (( SHIP || DEVELOPER_MODE )) && { print -u2 "--screenshots builds are for README screenshots only"; exit 2 }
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
[[ -d $APP ]] && /bin/rm -r $APP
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
scripts/vendor.sh $APP

# frangerctl decrypts secrets, so it runs with the hardened runtime: DYLD_INSERT_LIBRARIES and similar are ignored.
# Ad-hoc builds need library validation off for their separately signed libraries (see the entitlements file);
# the Developer ID build signs everything with one team and leaves it on.
codesign --force --sign - --options runtime --timestamp=none \
  --entitlements Resources/frangerctl-developer.entitlements $APP/Contents/MacOS/frangerctl
if (( DEVELOPER_MODE )); then
  if csrutil status 2>/dev/null | grep -q "status: enabled"; then
    print -u2 "note: SIP is on here, so macOS will kill this franger-es at launch. Run the app on a Mac (or VM) with SIP off."
  fi
  codesign --force --sign - --options runtime --timestamp=none \
    --entitlements Resources/franger-es-developer.entitlements $APP/Contents/MacOS/franger-es
else
  codesign --force --sign - --options runtime --timestamp=none $APP/Contents/MacOS/franger-es
fi
codesign --force --sign - --options runtime --timestamp=none $APP
print "Built $PWD/$APP"
