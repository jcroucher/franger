#!/bin/zsh
# Builds the C libraries Franger bundles (YubiKey support) from pinned upstream sources, instead of copying
# Homebrew's builds (PLAN §8, M5):
#
#   scripts/build-deps.sh            # builds into app/.vendor/deps/<arch>/prefix
#
# - Each source tarball is pinned by SHA-256 here. The pins were cross-checked against Homebrew's formulae and,
#   for OpenSSL, against the .sha256 OpenSSL publishes with the release (re-checked on every build).
# - Built for this Mac's architecture with macOS 15 as the minimum, with only what Franger uses: no tools,
#   examples, tests, manuals or docs.
# - pkg-config is pointed only at the libraries built here, so nothing from Homebrew leaks in.
# scripts/vendor.sh bundles these when they exist, and falls back to Homebrew's builds for development.
set -euo pipefail
cd "${0:A:h}/.."
ARCH=$(uname -m)
ROOT=$PWD/.vendor/deps/$ARCH
SRC=$ROOT/src
PREFIX=$ROOT/prefix
mkdir -p $SRC $PREFIX
export MACOSX_DEPLOYMENT_TARGET=15.0
export PKG_CONFIG_LIBDIR=$PREFIX/lib/pkgconfig
export PKG_CONFIG_PATH=
JOBS=$(sysctl -n hw.ncpu)

OPENSSL_VERSION=4.1.1
OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
LIBCBOR_VERSION=0.15.1
LIBCBOR_SHA256=c91d9ecbb5c85a019a0529350e5fc6c9b93375f39ae16b337059ca4fa520bc53
LIBFIDO2_VERSION=1.17.0
LIBFIDO2_SHA256=ace062d14a482ff9325410ff63d06c8b5fe87e79ebc18dda07add2bc0188c77f

sha() { shasum -a 256 "$1" | cut -d' ' -f1 }
fetch() { # url file sha256
  if [[ ! -f $2 ]]; then
    print "build-deps: downloading ${2:t}"
    curl -fsSL --proto '=https' -o $2.part "$1"
    mv $2.part $2
  fi
  if [[ $(sha $2) != $3 ]]; then
    /bin/rm -f $2
    print -u2 "build-deps: ${2:t} does not match the pinned SHA-256; refusing it"
    exit 1
  fi
}
unpack() { # tarball dir
  [[ -d $2 ]] && return
  mkdir -p $2.part
  tar -xzf $1 -C $2.part --strip-components 1
  mv $2.part $2
}

# --- OpenSSL (libcrypto only is used) --------------------------------------------------------------------------
OSSL_TGZ=$SRC/openssl-$OPENSSL_VERSION.tar.gz
fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" $OSSL_TGZ $OPENSSL_SHA256
published=$(curl -fsSL --proto '=https' "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz.sha256" | awk '{print $1}')
[[ $published == $OPENSSL_SHA256 ]] || { print -u2 "build-deps: OpenSSL's published SHA-256 ($published) differs from the pin"; exit 1 }
if [[ ! -f $PREFIX/lib/libcrypto.dylib ]]; then
  unpack $OSSL_TGZ $SRC/openssl-$OPENSSL_VERSION
  ( cd $SRC/openssl-$OPENSSL_VERSION
    target=$([[ $ARCH == arm64 ]] && echo darwin64-arm64-cc || echo darwin64-x86_64-cc)
    ./Configure $target shared no-tests no-docs no-apps no-legacy no-ssl3 no-comp --prefix=$PREFIX --libdir=lib \
      -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET > $ROOT/openssl-configure.log
    make -j$JOBS build_libs > $ROOT/openssl-build.log
    make install_dev > $ROOT/openssl-install.log )
fi

# --- libcbor ---------------------------------------------------------------------------------------------------
CBOR_TGZ=$SRC/libcbor-$LIBCBOR_VERSION.tar.gz
fetch "https://github.com/PJK/libcbor/archive/refs/tags/v$LIBCBOR_VERSION.tar.gz" $CBOR_TGZ $LIBCBOR_SHA256
if [[ ! -f $PREFIX/lib/libcbor.dylib ]]; then
  unpack $CBOR_TGZ $SRC/libcbor-$LIBCBOR_VERSION
  cmake -S $SRC/libcbor-$LIBCBOR_VERSION -B $ROOT/build-libcbor -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DWITH_EXAMPLES=OFF -DWITH_TESTS=OFF -DCMAKE_INSTALL_PREFIX=$PREFIX -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET -DCMAKE_OSX_ARCHITECTURES=$ARCH > $ROOT/libcbor-configure.log
  cmake --build $ROOT/build-libcbor -j$JOBS > $ROOT/libcbor-build.log
  cmake --install $ROOT/build-libcbor > $ROOT/libcbor-install.log
fi

# --- zlib: macOS's own (in the SDK), described for pkg-config since only this prefix is searched ----------------
SDK=$(xcrun --show-sdk-path)
mkdir -p $PREFIX/lib/pkgconfig
cat > $PREFIX/lib/pkgconfig/zlib.pc <<ZLIB
Name: zlib
Description: macOS system zlib
Version: $(awk '/#define ZLIB_VERSION/ {gsub(/"/, "", $3); print $3}' $SDK/usr/include/zlib.h)
Cflags: -I$SDK/usr/include
Libs: -lz
ZLIB

# --- libfido2 --------------------------------------------------------------------------------------------------
FIDO_TGZ=$SRC/libfido2-$LIBFIDO2_VERSION.tar.gz
fetch "https://github.com/Yubico/libfido2/archive/refs/tags/$LIBFIDO2_VERSION.tar.gz" $FIDO_TGZ $LIBFIDO2_SHA256
if [[ ! -f $PREFIX/lib/libfido2.dylib ]]; then
  unpack $FIDO_TGZ $SRC/libfido2-$LIBFIDO2_VERSION
  cmake -S $SRC/libfido2-$LIBFIDO2_VERSION -B $ROOT/build-libfido2 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DBUILD_STATIC_LIBS=OFF -DBUILD_EXAMPLES=OFF -DBUILD_MANPAGES=OFF -DBUILD_TOOLS=OFF -DBUILD_TESTS=OFF \
    -DCMAKE_PREFIX_PATH=$PREFIX -DCMAKE_IGNORE_PREFIX_PATH=/opt/homebrew \
    -DCMAKE_INSTALL_PREFIX=$PREFIX -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET -DCMAKE_OSX_ARCHITECTURES=$ARCH > $ROOT/libfido2-configure.log
  cmake --build $ROOT/build-libfido2 -j$JOBS > $ROOT/libfido2-build.log
  cmake --install $ROOT/build-libfido2 > $ROOT/libfido2-install.log
fi

# Nothing built here may load anything from Homebrew.
# Captured, not piped into grep -q: under pipefail an early grep exit can make this check miss a match.
if [[ "$(otool -L $PREFIX/lib/libfido2.dylib $PREFIX/lib/libcbor.dylib $PREFIX/lib/libcrypto.dylib)" == *"/opt/homebrew"* ]]; then
  print -u2 "build-deps: a library links to /opt/homebrew"; exit 1
fi
cat > $ROOT/versions.txt <<EOF
openssl $OPENSSL_VERSION $OPENSSL_SHA256
libcbor $LIBCBOR_VERSION $LIBCBOR_SHA256
libfido2 $LIBFIDO2_VERSION $LIBFIDO2_SHA256
EOF
print "build-deps: built OpenSSL $OPENSSL_VERSION, libcbor $LIBCBOR_VERSION and libfido2 $LIBFIDO2_VERSION into $PREFIX"
