#!/bin/sh
set -e

ZLIB_VER=2.3.3
ZLIB_DIR=zlib-ng-"$ZLIB_VER"
ZLIB_BINS=`pwd`/zlib-ng-bins
ZLIB_BINS_STATIC="$ZLIB_BINS"-static
ZLIB_PKG=$ZLIB_VER.tar.gz
ZLIB_URL=https://github.com/zlib-ng/zlib-ng/archive/refs/tags/$ZLIB_PKG


if [ -f .$ZLIB_DIR ]; then
 echo $ZLIB_DIR already installed... delete .$ZLIB_DIR to rebuild...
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

rm -f .zlib-* 2>/dev/null

echo building $ZLIB_DIR

if [ ! -f $ZLIB_PKG ]; then
 curl -L -O $ZLIB_URL
fi

if [ ! -d $ZLIB_DIR ]; then
 tar -xzf $ZLIB_PKG
fi

rm -rf "$ZLIB_BINS" "$ZLIB_BINS_STATIC"
cd "$ZLIB_DIR"

CFLAGS="-fPIC $CFLAGS" ./configure
$MAKE clean
$MAKE -j
$MAKE install prefix="$ZLIB_BINS"

#./configure --static
#$MAKE clean
#$MAKE -j
#$MAKE install prefix="$ZLIB_BINS_STATIC"

cd ..

touch .$ZLIB_DIR

