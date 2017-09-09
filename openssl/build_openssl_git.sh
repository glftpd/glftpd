#!/bin/sh

OPENSSL_DIR=openssl
OPENSSL_BINS=`pwd`/openssl_bins
OPENSSL_BINS_STATIC="$OPENSSL_BINS"-static

echo building $OPENSSL_DIR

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

