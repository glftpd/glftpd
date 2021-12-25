#!/bin/sh

#OPENSSL_DIR=openssl-1.1.1k
OPENSSL_DIR=openssl-3.0.1
OPENSSL_BINS=`pwd`/openssl_bins
OPENSSL_BINS_STATIC="$OPENSSL_BINS"-static
OPENSSL_PKG=$OPENSSL_DIR.tar.gz
OPENSSL_URL=https://www.openssl.org/source/$OPENSSL_PKG


if [ -f .$OPENSSL_DIR ]; then
 echo $OPENSSL_DIR already installed... delete .$OPENSSL_DIR to rebuild...
 exit 0
fi


rm -f .openssl-* 2>/dev/null

echo building $OPENSSL_DIR

if [ ! -f $OPENSSL_PKG ]; then
 curl -O $OPENSSL_URL
fi

if [ ! -d $OPENSSL_DIR ]; then
 tar -xzf $OPENSSL_PKG
fi

rm -rf "$OPENSSL_BINS" "$OPENSSL_BINS_STATIC"
cd "$OPENSSL_DIR"
./config --prefix="$OPENSSL_BINS" no-threads no-tests enable-ktls
make clean
make
make install_sw
./config --prefix="$OPENSSL_BINS_STATIC" no-shared no-threads no-tests enable-ktls
make clean
make
make install_sw

cp "$OPENSSL_BINS_STATIC"/bin/openssl "$OPENSSL_BINS"/bin
cd ..

touch .$OPENSSL_DIR

