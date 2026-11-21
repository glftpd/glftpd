#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "${SCRIPT_DIR}/versions.env"

DEPS_PREFIX="${DEPS_PREFIX:-${SCRIPT_DIR}/install}"
DEPS_SRC="${DEPS_SRC:-${SCRIPT_DIR}/src}"
DEPS_TARBALLS="${DEPS_TARBALLS:-${SCRIPT_DIR}/tarballs}"
FORCE=0
ONLY=""

for arg in "$@"; do
    case "$arg" in
        --force)
            FORCE=1
            ;;
        --only=openssl)
            ONLY="openssl"
            ;;
        --only=zlib-ng)
            ONLY="zlib-ng"
            ;;
        --prefix=*)
            DEPS_PREFIX="${arg#--prefix=}"
            ;;
        -h|--help)
            echo "Usage: $0 [--force] [--only=openssl|zlib-ng] [--prefix=<dir>]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 1
            ;;
    esac
done

case "$DEPS_PREFIX" in
    /*) ;;
    *) DEPS_PREFIX="$(pwd)/${DEPS_PREFIX}" ;;
esac

detect_make() {
    if [ -n "${MAKE:-}" ]; then
        echo "$MAKE"
    elif command -v gmake >/dev/null 2>&1; then
        echo gmake
    else
        echo make
    fi
}

detect_nproc() {
    nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v sha256 >/dev/null 2>&1; then
        sha256 -q "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "No SHA-256 tool found (need sha256sum, sha256, or shasum)" >&2
        return 1
    fi
}

download_and_verify() {
    url="$1"
    dest="$2"
    expected="$3"

    mkdir -p "$(dirname "$dest")"
    if [ -f "$dest" ]; then
        actual=$(sha256_file "$dest")
        if [ "$actual" != "$expected" ]; then
            echo "Cached $(basename "$dest") SHA-256 mismatch ($actual != $expected); re-downloading..."
            rm -f "$dest"
        fi
    fi

    if [ ! -f "$dest" ]; then
        echo "Downloading $url ..."
        curl -fsSL -o "${dest}.tmp" "$url"
        mv -f "${dest}.tmp" "$dest"
    fi

    actual=$(sha256_file "$dest")
    if [ "$actual" != "$expected" ]; then
        echo "SHA-256 verification failed for $dest: expected $expected, got $actual" >&2
        rm -f "$dest"
        exit 1
    fi
    echo "Verified $(basename "$dest") SHA-256: $actual"
}

MAKE=$(detect_make)
export MAKE
NPROC=$(detect_nproc)

mkdir -p "$DEPS_PREFIX" "$DEPS_SRC" "$DEPS_TARBALLS"

build_openssl() {
    stamp="${DEPS_PREFIX}/.openssl-${OPENSSL_VERSION}"
    if [ "$FORCE" -eq 0 ] && [ -f "$stamp" ] && [ -x "${DEPS_PREFIX}/bin/openssl" ] && [ -f "${DEPS_PREFIX}/lib/libssl.a" ]; then
        echo "openssl-${OPENSSL_VERSION} already installed in ${DEPS_PREFIX}; skipping (pass --force to rebuild)."
        return 0
    fi

    pkg="${DEPS_TARBALLS}/openssl-${OPENSSL_VERSION}.tar.gz"
    src="${DEPS_SRC}/openssl-${OPENSSL_VERSION}"
    static_tmp="${DEPS_PREFIX}-openssl-static"

    download_and_verify "$OPENSSL_URL" "$pkg" "$OPENSSL_SHA256"

    rm -rf "$src" "$static_tmp"
    tar -xzf "$pkg" -C "$DEPS_SRC"

    # Fix OpenSSL 4.x kTLS parameter naming mismatch on FreeBSD (length vs lengthi) if present
    if [ -f "${src}/include/internal/ktls.h" ]; then
        if command -v perl >/dev/null 2>&1; then
            perl -pi -e 's/\blengthi\b/length/g' "${src}/include/internal/ktls.h"
        else
            sed -i.bak 's/lengthi/length/g' "${src}/include/internal/ktls.h" 2>/dev/null && rm -f "${src}/include/internal/ktls.h.bak"
        fi
    fi

    echo "Building OpenSSL ${OPENSSL_VERSION} (shared + static PIC libraries) -> ${DEPS_PREFIX}"
    (
        cd "$src"
        ./config --prefix="${DEPS_PREFIX}" --libdir=lib no-threads no-tests enable-ktls
        "$MAKE" clean
        "$MAKE" -j"$NPROC"
        "$MAKE" install_sw
    )

    echo "Building OpenSSL ${OPENSSL_VERSION} (static CLI binary for packaging)"
    (
        cd "$src"
        ./config --prefix="${static_tmp}" --libdir=lib no-shared no-threads no-tests enable-ktls
        "$MAKE" clean
        "$MAKE" -j"$NPROC"
        "$MAKE" install_sw
    )

    mkdir -p "${DEPS_PREFIX}/bin"
    cp -f "${static_tmp}/bin/openssl" "${DEPS_PREFIX}/bin/openssl"
    rm -rf "$static_tmp" "$src"

    rm -f "${DEPS_PREFIX}"/.openssl-*
    touch "$stamp"
}

build_zlib_ng() {
    stamp="${DEPS_PREFIX}/.zlib-ng-${ZLIBNG_VERSION}"
    if [ "$FORCE" -eq 0 ] && [ -f "$stamp" ] && [ -f "${DEPS_PREFIX}/include/zlib-ng.h" ] && [ -f "${DEPS_PREFIX}/lib/libz-ng.a" ]; then
        echo "zlib-ng-${ZLIBNG_VERSION} already installed in ${DEPS_PREFIX}; skipping (pass --force to rebuild)."
        return 0
    fi

    pkg="${DEPS_TARBALLS}/zlib-ng-${ZLIBNG_VERSION}.tar.gz"
    src="${DEPS_SRC}/zlib-ng-${ZLIBNG_VERSION}"

    download_and_verify "$ZLIBNG_URL" "$pkg" "$ZLIBNG_SHA256"

    rm -rf "$src"
    tar -xzf "$pkg" -C "$DEPS_SRC"

    if command -v ninja >/dev/null 2>&1; then
        gen_arg="-GNinja"
    else
        gen_arg=""
    fi

    echo "Building zlib-ng ${ZLIBNG_VERSION} (static PIC + shared) -> ${DEPS_PREFIX}"
    cmake -S "$src" -B "${src}/build-static" $gen_arg \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="${DEPS_PREFIX}" \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=OFF \
        -DZLIB_ENABLE_TESTS=OFF \
        -DWITH_GTEST=OFF
    cmake --build "${src}/build-static" -j"$NPROC"
    cmake --install "${src}/build-static"

    cmake -S "$src" -B "${src}/build-shared" $gen_arg \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="${DEPS_PREFIX}" \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DBUILD_SHARED_LIBS=ON \
        -DZLIB_ENABLE_TESTS=OFF \
        -DWITH_GTEST=OFF
    cmake --build "${src}/build-shared" -j"$NPROC"
    cmake --install "${src}/build-shared"

    rm -rf "$src"
    rm -f "${DEPS_PREFIX}"/.zlib-ng-*
    touch "$stamp"
}

if [ -z "$ONLY" ] || [ "$ONLY" = "openssl" ]; then
    build_openssl
fi
if [ -z "$ONLY" ] || [ "$ONLY" = "zlib-ng" ]; then
    build_zlib_ng
fi
