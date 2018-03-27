#!/bin/sh

OPENSSL_DIR=openssl-1.1.0h
OPENSSL_BINS=`pwd`/openssl_bins
OPENSSL_BINS_STATIC="$OPENSSL_BINS"-static
OPENSSL_PKG=$OPENSSL_DIR.tar.gz
OPENSSL_URL=https://www.openssl.org/source/$OPENSSL_PKG

echo building $OPENSSL_DIR

if [ ! -f $OPENSSL_PKG ]; then
 curl -O $OPENSSL_URL
fi

if [ ! -d $OPENSSL_DIR ]; then
 tar -xzf $OPENSSL_PKG
fi

rm -rf "$OPENSSL_BINS" "$OPENSSL_BINS_STATIC"
cd "$OPENSSL_DIR"
./config --prefix="$OPENSSL_BINS" no-threads
make clean
make
make install
./config --prefix="$OPENSSL_BINS_STATIC" no-shared no-threads
make clean
make
make install

cp "$OPENSSL_BINS_STATIC"/bin/openssl "$OPENSSL_BINS"/bin
cd ..

