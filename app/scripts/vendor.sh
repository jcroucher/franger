#!/bin/zsh
# Puts Franger's third-party components into an app bundle, so users have nothing to install:
#
#   scripts/vendor.sh path/to/Franger.app
#
# - Gitleaks: the official release for this Mac's architecture, at a pinned version, checked against a SHA-256 kept
#   in this file. It's downloaded at BUILD time only (cached in app/.vendor); the app never downloads anything.
# - OSV-Scanner: the official release binary for this architecture, SHA-256 pinned the same way, plus its licence
#   from the same tag (also pinned). Its vulnerability databases are data, downloaded later only when the user asks.
# - Opengrep (code-pattern checks with Franger's own rules): the official release binary, SHA-256 pinned, plus its
#   LGPL-2.1 licence from the same tag. Unmodified; its source is the same tag. Large (~170 MB): set
#   FRANGER_SKIP_OPENGREP=1 for a lighter development bundle (the app then reports code checks as unavailable).
# - libfido2 (+ libcbor, OpenSSL's libcrypto), for YubiKeys: built from pinned sources by scripts/build-deps.sh when
#   that has run (releases), else copied from Homebrew (development); either way relinked to load from the app's
#   Frameworks folder.
#
# - Licence notices for the Go modules inside Gitleaks and OSV-Scanner (scripts/go-notices.swift: each module is
#   downloaded from the Go proxy at build time and checked against the checksum recorded in the binary).
# - An SPDX SBOM of all of the above plus the Swift packages (scripts/sbom.swift): Contents/Resources/sbom.spdx.json.
#
# Writes Contents/Resources/components.json (name, version, source, licence, SHA-256 of each bundled file), which
# the app shows on its Trusted Components page and checks the files against. Licence texts go to
# Contents/Resources/Licenses.
set -euo pipefail
cd "${0:A:h}/.."
APP=${1:?usage: scripts/vendor.sh path/to/Franger.app}
MACOS=$APP/Contents/MacOS
FW=$APP/Contents/Frameworks
LIC=$APP/Contents/Resources/Licenses
CACHE=.vendor
mkdir -p $FW $LIC $CACHE

GITLEAKS_VERSION=8.30.1
typeset -A GITLEAKS_SHA256=(
  arm64  b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
  x86_64 dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
)

OSV_VERSION=2.7.1
typeset -A OSV_SHA256=(
  arm64  b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3
  x86_64 b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b
)
OSV_LICENSE_SHA256=cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30

OPENGREP_VERSION=2.1.0
typeset -A OPENGREP_SHA256=(  # the digests GitHub publishes for the release assets, checked on download 2026-12-15 (arm64)
  arm64  0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd
  x86_64 4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da
)
OPENGREP_LICENSE_SHA256=20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331

sha() { shasum -a 256 "$1" | cut -d' ' -f1 }
entries=()
# Signs the file (ad hoc, or Developer ID with the hardened runtime when build-app.sh --sign passes
# VENDOR_SIGN_IDENTITY) and records it. Hashes are taken after signing, so they match what ships.
entry() { # name version source licence file [upstream-sha256]
  if [[ -n ${VENDOR_SIGN_IDENTITY:-} ]]; then
    codesign --force --sign $VENDOR_SIGN_IDENTITY --options runtime --timestamp $5
  else
    codesign --force --sign - --timestamp=none $5
  fi
  entries+=("{\"name\":\"$1\",\"version\":\"$2\",\"source\":\"$3\",\"licence\":\"$4\",\"file\":\"${5#$APP/}\",\"sha256\":\"$(sha $5)\",\"upstreamSha256\":\"${6:-}\"}")
}

# --- Gitleaks -------------------------------------------------------------------------------------------------
ARCH=$(uname -m)
GL_ARCH=$([[ $ARCH == arm64 ]] && echo arm64 || echo x64)
TARBALL=$CACHE/gitleaks_${GITLEAKS_VERSION}_darwin_${GL_ARCH}.tar.gz
if [[ ! -f $TARBALL ]]; then
  print "vendor: downloading Gitleaks $GITLEAKS_VERSION ($GL_ARCH)"
  curl -fsSL --proto '=https' -o $TARBALL.part \
    "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_darwin_${GL_ARCH}.tar.gz"
  mv $TARBALL.part $TARBALL
fi
if [[ $(sha $TARBALL) != ${GITLEAKS_SHA256[$ARCH]} ]]; then
  /bin/rm -f $TARBALL
  print -u2 "vendor: Gitleaks download does not match the pinned SHA-256; refusing to bundle it"
  exit 1
fi
TMP=$(mktemp -d)
tar -xzf $TARBALL -C $TMP gitleaks LICENSE
install -m 755 $TMP/gitleaks $MACOS/gitleaks
cp $TMP/LICENSE $LIC/gitleaks-LICENSE.txt
/bin/rm -r $TMP
entry Gitleaks $GITLEAKS_VERSION "github.com/gitleaks/gitleaks release, SHA-256 pinned" MIT $MACOS/gitleaks ${GITLEAKS_SHA256[$ARCH]}
swift scripts/go-notices.swift $MACOS/gitleaks $CACHE/go-modules $LIC/gitleaks-go-modules.txt $CACHE/gitleaks-go-modules.json

# --- OSV-Scanner ----------------------------------------------------------------------------------------------
OSV_ARCH=$([[ $ARCH == arm64 ]] && echo arm64 || echo amd64)
fetch() { # url file sha256 what
  if [[ ! -f $2 ]]; then
    print "vendor: downloading $4"
    curl -fsSL --proto '=https' -o $2.part "$1"
    mv $2.part $2
  fi
  if [[ $(sha $2) != $3 ]]; then
    /bin/rm -f $2
    print -u2 "vendor: $4 does not match the pinned SHA-256; refusing to bundle it"
    exit 1
  fi
}
OSV_BIN=$CACHE/osv-scanner_${OSV_VERSION}_darwin_$OSV_ARCH
fetch "https://github.com/google/osv-scanner/releases/download/v$OSV_VERSION/osv-scanner_darwin_$OSV_ARCH" $OSV_BIN ${OSV_SHA256[$ARCH]} \
  "OSV-Scanner $OSV_VERSION ($OSV_ARCH)"
fetch "https://raw.githubusercontent.com/google/osv-scanner/v$OSV_VERSION/LICENSE" $CACHE/osv-scanner-$OSV_VERSION-LICENSE \
  $OSV_LICENSE_SHA256 "OSV-Scanner's licence"
install -m 755 $OSV_BIN $MACOS/osv-scanner
cp $CACHE/osv-scanner-$OSV_VERSION-LICENSE $LIC/osv-scanner-LICENSE.txt
entry OSV-Scanner $OSV_VERSION "github.com/google/osv-scanner release, SHA-256 pinned" Apache-2.0 $MACOS/osv-scanner ${OSV_SHA256[$ARCH]}
swift scripts/go-notices.swift $MACOS/osv-scanner $CACHE/go-modules $LIC/osv-scanner-go-modules.txt $CACHE/osv-scanner-go-modules.json

# --- Opengrep ---------------------------------------------------------------------------------------------------
if [[ -z ${FRANGER_SKIP_OPENGREP:-} ]]; then
  OG_ARCH=$([[ $ARCH == arm64 ]] && echo arm64 || echo x86)
  OG_BIN=$CACHE/opengrep_${OPENGREP_VERSION}_osx_$OG_ARCH
  fetch "https://github.com/opengrep/opengrep/releases/download/v$OPENGREP_VERSION/opengrep_osx_$OG_ARCH" $OG_BIN ${OPENGREP_SHA256[$ARCH]} \
    "Opengrep $OPENGREP_VERSION ($OG_ARCH)"
  fetch "https://raw.githubusercontent.com/opengrep/opengrep/v$OPENGREP_VERSION/LICENSE" $CACHE/opengrep-$OPENGREP_VERSION-LICENSE \
    $OPENGREP_LICENSE_SHA256 "Opengrep's licence"
  install -m 755 $OG_BIN $MACOS/opengrep
  cp $CACHE/opengrep-$OPENGREP_VERSION-LICENSE $LIC/opengrep-LICENSE.txt
  print "Opengrep $OPENGREP_VERSION is distributed unmodified under the LGPL-2.1. Source: https://github.com/opengrep/opengrep/tree/v$OPENGREP_VERSION" \
    > $LIC/opengrep-SOURCE.txt
  entry Opengrep $OPENGREP_VERSION "github.com/opengrep/opengrep release, SHA-256 pinned" LGPL-2.1 $MACOS/opengrep ${OPENGREP_SHA256[$ARCH]}
fi

# --- Swift packages compiled into Franger ---------------------------------------------------------------------
SECP=.build/checkouts/swift-secp256k1
[[ -f $SECP/LICENSE ]] || { print -u2 "vendor: build first (swift build) so the package checkouts exist"; exit 1; }
cp $SECP/LICENSE $LIC/swift-secp256k1-LICENSE.txt
cp $SECP/Sources/libsecp256k1/COPYING $LIC/libsecp256k1-COPYING.txt
cp $SECP/Sources/P256K/swift-crypto/LICENSE.txt $LIC/swift-crypto-LICENSE.txt

# --- libfido2 and its dependencies ----------------------------------------------------------------------------
# From pinned sources (scripts/build-deps.sh) when built; otherwise Homebrew's builds, for development only.
DEPS=$PWD/.vendor/deps/$(uname -m)
if [[ -f $MACOS/frangerctl ]]; then
  names=(libfido2.1.dylib libcbor.0.15.dylib libcrypto.4.dylib)
  if [[ -f $DEPS/versions.txt ]]; then
    origin="built from pinned source (scripts/build-deps.sh)"
    for n in $names; do install -m 644 "$(realpath $DEPS/prefix/lib/$n)" $FW/$n; done
    ver() { awk -v n=$1 '$1 == n {print $2}' $DEPS/versions.txt }
    cp $DEPS/src/libfido2-$(ver libfido2)/LICENSE $LIC/libfido2-LICENSE.txt
    cp $DEPS/src/libcbor-$(ver libcbor)/LICENSE.md $LIC/libcbor-LICENSE.txt
    cp $DEPS/src/openssl-$(ver openssl)/LICENSE.txt $LIC/openssl-LICENSE.txt
    v_fido=$(ver libfido2); v_cbor=$(ver libcbor); v_ssl=$(ver openssl)
  else
    if [[ -n ${FRANGER_REQUIRE_SOURCE_LIBS:-} || -n ${VENDOR_SIGN_IDENTITY:-} ]]; then
      print -u2 "vendor: this build is meant to ship, but the YubiKey libraries haven't been built from source (scripts/build-deps.sh)"
      exit 1
    fi
    print "vendor: no source build of the YubiKey libraries; using Homebrew's (development only; run scripts/build-deps.sh for a release)"
    for f in libfido2 libcbor openssl@4; do
      [[ -d /opt/homebrew/opt/$f ]] || { print -u2 "vendor: $f isn't installed (brew install libfido2)"; exit 1; }
    done
    origin="Homebrew build, relinked into the app (development build: not for release)"
    install -m 644 "$(realpath /opt/homebrew/opt/libfido2/lib/libfido2.1.dylib)" $FW/libfido2.1.dylib
    install -m 644 "$(realpath /opt/homebrew/opt/libcbor/lib/libcbor.0.15.dylib)" $FW/libcbor.0.15.dylib
    install -m 644 "$(realpath /opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib)" $FW/libcrypto.4.dylib
    cp "$(realpath /opt/homebrew/opt/libfido2)/LICENSE" $LIC/libfido2-LICENSE.txt
    cp "$(realpath /opt/homebrew/opt/libcbor)/LICENSE.md" $LIC/libcbor-LICENSE.txt
    cp "$(realpath /opt/homebrew/opt/openssl@4)/LICENSE.txt" $LIC/openssl-LICENSE.txt
    v_fido=$(basename "$(realpath /opt/homebrew/opt/libfido2)"); v_cbor=$(basename "$(realpath /opt/homebrew/opt/libcbor)")
    v_ssl=$(basename "$(realpath /opt/homebrew/opt/openssl@4)")
  fi
  # Each library and frangerctl load the copies through @rpath, whatever path they were linked against.
  for n in $names; do install_name_tool -id @rpath/$n $FW/$n 2>/dev/null; done
  for target in $FW/*.dylib $MACOS/frangerctl; do
    for dep in $(otool -L $target | tail -n +2 | awk '{print $1}'); do
      (( ${names[(Ie)${dep:t}]} )) && [[ $dep != @rpath/* ]] && install_name_tool -change $dep @rpath/${dep:t} $target 2>/dev/null
    done
  done
  install_name_tool -add_rpath @executable_path/../Frameworks $MACOS/frangerctl 2>/dev/null || true
  # Captured, not piped into grep -q: under pipefail an early grep exit can make this check miss a match.
  if [[ "$(otool -L $MACOS/frangerctl $FW/*.dylib)" =~ "/opt/homebrew|\.vendor/deps" ]]; then
    print -u2 "vendor: something still links outside the app"; exit 1
  fi
  entry "libfido2 (Yubico)" "$v_fido" "$origin" BSD-2-Clause $FW/libfido2.1.dylib
  entry libcbor "$v_cbor" "$origin" MIT $FW/libcbor.0.15.dylib
  entry "OpenSSL libcrypto" "$v_ssl" "$origin" Apache-2.0 $FW/libcrypto.4.dylib
fi

print "[${(j:,:)entries}]" > $APP/Contents/Resources/components.json
swift scripts/sbom.swift $APP Package.resolved $CACHE/gitleaks-go-modules.json $CACHE/osv-scanner-go-modules.json
print "vendor: bundled ${#entries} component(s)"
