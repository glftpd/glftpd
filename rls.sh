#!/bin/sh
set -eu

CROSSCOMP=0
CMAKE_EXTRA_ARGS=""

if [ "${1:-}" = "cc" ]; then
    CROSSCOMP=1
    shift
fi

os="${1:-}"
outdir="${2:-}"
outdir="${outdir%/}"

if [ -z "$os" ]; then
    echo "missing OS parameter" >&2
    exit 1
fi

if [ -z "$outdir" ]; then
    echo "missing output dir" >&2
    exit 1
fi

shift 2
while [ "$#" -gt 0 ]; do
    CMAKE_EXTRA_ARGS="${CMAKE_EXTRA_ARGS} $1"
    shift
done

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT_DIR"

case "$outdir" in
    /*) STAGE_DIR="$outdir" ;;
    *)  STAGE_DIR="${ROOT_DIR}/${outdir}" ;;
esac

if [ -e "$STAGE_DIR" ]; then
    echo "output dir already exists: $outdir" >&2
    exit 1
fi

MISSING_TOOLS=""
add_missing() {
    MISSING_TOOLS="${MISSING_TOOLS} $1"
}

command -v cmake >/dev/null 2>&1 || add_missing "cmake"
command -v tar >/dev/null 2>&1 || add_missing "tar"
command -v gzip >/dev/null 2>&1 || add_missing "gzip"

if ! command -v bison >/dev/null 2>&1 && ! command -v yacc >/dev/null 2>&1 && ! command -v byacc >/dev/null 2>&1; then
    add_missing "bison/yacc/byacc"
fi

if ! command -v ninja >/dev/null 2>&1 && ! command -v make >/dev/null 2>&1 && ! command -v gmake >/dev/null 2>&1; then
    add_missing "ninja/make/gmake"
fi

if [ -n "${CC:-}" ]; then
    cc_cmd="${CC%% *}"
    command -v "$cc_cmd" >/dev/null 2>&1 || add_missing "$cc_cmd"
elif ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1; then
    add_missing "cc/gcc/clang"
fi

if [ "$CROSSCOMP" -eq 0 ] && [ "${SKIP_DEPS:-0}" -eq 0 ]; then
    command -v curl >/dev/null 2>&1 || add_missing "curl"
    command -v perl >/dev/null 2>&1 || add_missing "perl"
    if [ -n "${MAKE:-}" ]; then
        make_cmd="${MAKE%% *}"
        command -v "$make_cmd" >/dev/null 2>&1 || add_missing "$make_cmd"
    elif ! command -v gmake >/dev/null 2>&1 && ! command -v make >/dev/null 2>&1; then
        add_missing "make/gmake"
    fi
    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v sha256 >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        add_missing "sha256sum/sha256/shasum"
    fi
fi

if [ -n "$MISSING_TOOLS" ]; then
    echo "Error: missing required build tool(s):${MISSING_TOOLS}" >&2
    echo "Please install the missing prerequisites (see README.md) and retry." >&2
    exit 1
fi

if [ "$CROSSCOMP" -eq 0 ] && [ "${SKIP_DEPS:-0}" -eq 0 ]; then
    ./deps/build-deps.sh || { echo "Error building dependencies" >&2; exit 1; }
fi

NPROC=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)

if command -v mktemp >/dev/null 2>&1; then
    BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/glftpd-rls-${os}.XXXXXX")
else
    BUILD_DIR="${TMPDIR:-/tmp}/glftpd-rls-${os}.$$"
    rm -rf "$BUILD_DIR"
    mkdir -p "$BUILD_DIR"
fi
trap 'rm -rf "${BUILD_DIR:-}"' EXIT INT TERM HUP

GIT_BRANCH="${GIT_BRANCH:-$( (git -c "safe.directory=${ROOT_DIR}" rev-parse --abbrev-ref HEAD 2>/dev/null || true) | tr '/' '-' | tr ' ' '_')}"
GIT_COMMIT="${GIT_COMMIT:-$(git -c "safe.directory=${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || true)}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -c "safe.directory=${ROOT_DIR}" log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH

if command -v ninja >/dev/null 2>&1; then
    GEN_ARG="-GNinja"
else
    GEN_ARG=""
fi

# shellcheck disable=SC2086
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" $GEN_ARG \
    -DCMAKE_BUILD_TYPE=Release \
    -DGL_DEPS_PREFIX="${ROOT_DIR}/deps/install" \
    -DGL_GIT_BRANCH="${GIT_BRANCH}" \
    -DGL_GIT_COMMIT="${GIT_COMMIT}" \
    $CMAKE_EXTRA_ARGS

cmake --build "$BUILD_DIR" -j"$NPROC"
cmake --install "$BUILD_DIR" --prefix "$STAGE_DIR"

if [ ! -f "${STAGE_DIR}/bin/glftpd" ]; then
    echo "Error: ${STAGE_DIR}/bin/glftpd was not installed!" >&2
    exit 1
fi

if [ ! -f "${STAGE_DIR}/bin/glstrings.bin" ]; then
    echo "Error: ${STAGE_DIR}/bin/glstrings.bin was not installed!" >&2
    exit 1
fi

if [ "$CROSSCOMP" -eq 0 ] && [ ! -f "${STAGE_DIR}/bin/openssl" ]; then
    echo "Error: ${STAGE_DIR}/bin/openssl was not installed!" >&2
    exit 1
fi

STAGE_PARENT=$(dirname "$STAGE_DIR")
STAGE_NAME=$(basename "$STAGE_DIR")
echo "compiled ok, packing..."
if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
    ( cd "$STAGE_PARENT" && tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner -cf - "$STAGE_NAME" | gzip -n > "${STAGE_DIR}.tgz" ) || { echo "tar failed" >&2; exit 1; }
else
    ( cd "$STAGE_PARENT" && tar --uid 0 --gid 0 -cf - "$STAGE_NAME" | gzip -n > "${STAGE_DIR}.tgz" ) || { echo "tar failed" >&2; exit 1; }
fi
echo "${outdir}.tgz is done"
