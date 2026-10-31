#!/bin/sh
CC="${CC:-gcc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    if command -v cc >/dev/null 2>&1; then
        CC="cc"
    fi
fi
CFLAGS="${CFLAGS:-}"
LDFLAGS="${LDFLAGS:-}"
if [ -d /usr/local/include ]; then
    CFLAGS="$CFLAGS -I/usr/local/include"
fi
if [ -d /usr/local/lib ]; then
    LDFLAGS="$LDFLAGS -L/usr/local/lib"
fi
$CC $CFLAGS -o passchk passchk.c $LDFLAGS -lcrypto
