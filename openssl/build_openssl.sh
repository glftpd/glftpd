#!/bin/bash
OPENSSL_DIR=openssl-1.1.0
OPENSSL_BINS=`pwd`/openssl_bins
OPENSSL_BINS_STATIC="$OPENSSL_BINS"-static

rm -rf "$OPENSSL_BINS" "$OPENSSL_BINS_STATIC"
cd "$OPENSSL_DIR"
./config --prefix="$OPENSSL_BINS"
make clean
make
make install
./config --prefix="$OPENSSL_BINS_STATIC" no-shared
make clean
make
make install

cp "$OPENSSL_BINS_STATIC"/bin/openssl "$OPENSSL_BINS"/bin
cd ..

