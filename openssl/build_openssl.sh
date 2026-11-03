#!/bin/sh
set -e

OPENSSL_DIR=openssl-4.1.0
OPENSSL_BINS=`pwd`/openssl_bins
OPENSSL_BINS_STATIC="$OPENSSL_BINS"-static
OPENSSL_PKG=$OPENSSL_DIR.tar.gz
OPENSSL_URL=https://github.com/openssl/openssl/releases/download/$OPENSSL_DIR/$OPENSSL_PKG


if [ -f .$OPENSSL_DIR ]; then
 echo $OPENSSL_DIR already installed... delete .$OPENSSL_DIR to rebuild...
 exit 0
fi

if [ -z "$MAKE" ]; then
 if [ ! -z `which gmake` ]; then
  MAKE=gmake
 else
  MAKE=make
 fi
 export MAKE=$MAKE
fi
echo MAKE=$MAKE

rm -f .openssl-* 2>/dev/null

echo building $OPENSSL_DIR

if [ ! -f $OPENSSL_PKG ]; then
 curl -L -O $OPENSSL_URL
fi

if [ ! -d $OPENSSL_DIR ]; then
 tar -xzf $OPENSSL_PKG
fi

# Fix OpenSSL 4.0.2 kTLS parameter naming mismatch on FreeBSD (length vs lengthi)
if [ -f "$OPENSSL_DIR/include/internal/ktls.h" ]; then
 if command -v perl >/dev/null 2>&1; then
  perl -pi -e 's/\blengthi\b/length/g' "$OPENSSL_DIR/include/internal/ktls.h"
 else
  sed -i.bak 's/lengthi/length/g' "$OPENSSL_DIR/include/internal/ktls.h" 2>/dev/null && rm -f "$OPENSSL_DIR/include/internal/ktls.h.bak"
 fi
fi

rm -rf "$OPENSSL_BINS" "$OPENSSL_BINS_STATIC"
cd "$OPENSSL_DIR"
./config --prefix="$OPENSSL_BINS" no-threads no-tests enable-ktls
$MAKE clean
$MAKE -j
$MAKE install_sw

./config --prefix="$OPENSSL_BINS_STATIC" no-shared no-threads no-tests enable-ktls
$MAKE clean
$MAKE -j
$MAKE install_sw

cp "$OPENSSL_BINS_STATIC"/bin/openssl "$OPENSSL_BINS"/bin
cd ..

touch .$OPENSSL_DIR

