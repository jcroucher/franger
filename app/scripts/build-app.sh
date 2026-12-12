#!/bin/zsh
# Builds Franger.app from the SwiftPM package (no Xcode project needed).
#   scripts/build-app.sh [debug|release]   → app/build/Franger.app
# Ad-hoc signed for local use. Developer ID signing + notarisation come with M5.
set -euo pipefail
cd "${0:A:h}/.."
CONFIG=${1:-release}

swift build -c $CONFIG --product Franger
swift build -c $CONFIG --product frangerctl
BIN=$(swift build -c $CONFIG --show-bin-path)/Franger
CTL=$(swift build -c $CONFIG --show-bin-path)/frangerctl

APP=build/Franger.app
mkdir -p build
[[ -d $APP ]] && /bin/rm -r $APP
mkdir -p $APP/Contents/MacOS $APP/Contents/Resources
cp $BIN $APP/Contents/MacOS/Franger
cp $CTL $APP/Contents/MacOS/frangerctl
[[ -f Resources/AppIcon.icns ]] && cp Resources/AppIcon.icns $APP/Contents/Resources/
# Brand images (SwiftPM resource bundle; Bundle.module finds it in Contents/Resources).
cp -R $(swift build -c $CONFIG --show-bin-path)/Franger_Franger.bundle $APP/Contents/Resources/

VERSION=$(git describe --tags --always 2>/dev/null || echo dev)
cat > $APP/Contents/Info.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Franger</string>
  <key>CFBundleDisplayName</key><string>Franger</string>
  <key>CFBundleIdentifier</key><string>dev.franger.app</string>
  <key>CFBundleExecutable</key><string>Franger</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>Open source. Preview (M4).</string>
</dict>
</plist>
PLIST

# Third-party components (Gitleaks, libfido2 and its libraries), so the user has nothing to install.
scripts/vendor.sh $APP

# No hardened runtime on the ad-hoc frangerctl: library validation would refuse its bundled libraries, which are
# ad-hoc signed separately. The Developer ID build (M5) signs everything with one team and turns it back on.
codesign --force --sign - --timestamp=none $APP/Contents/MacOS/frangerctl
codesign --force --sign - --options runtime --timestamp=none $APP
print "Built $PWD/$APP"
