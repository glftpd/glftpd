#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CHECK=0
CORE_ONLY=0
TARGET=""

usage() {
    cat <<'EOF'
Usage: pq-apply.sh [options] [TARGET_REPO]

Apply the post-quantum TLS patch set in order.

Options:
  -n, --check   Check patches apply without modifying files
      --core    Apply only core patches 0001-0003
  -h, --help    Show this help

TARGET_REPO defaults to the git repository containing this script.
EOF
}

die() {
    echo "pq-apply.sh: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -n|--check)
            CHECK=1
            ;;
        --core)
            CORE_ONLY=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "pq-apply.sh: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            [ -z "$TARGET" ] || die "unexpected extra argument: $1"
            TARGET=$1
            ;;
    esac
    shift
done

while [ "$#" -gt 0 ]; do
    [ -z "$TARGET" ] || die "unexpected extra argument: $1"
    TARGET=$1
    shift
done

if [ -z "$TARGET" ]; then
    TARGET=$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null) ||
        die "cannot find git repository containing script; pass TARGET_REPO"
fi
[ -d "$TARGET" ] || die "target directory not found: $TARGET"
TARGET=$(CDPATH='' cd -- "$TARGET" && pwd)
git -C "$TARGET" rev-parse --is-inside-work-tree >/dev/null 2>&1 ||
    die "not a git worktree: $TARGET"

if [ "$CORE_ONLY" -eq 1 ]; then
    set -- "$SCRIPT_DIR"/000[1-3]-*.patch
else
    set -- "$SCRIPT_DIR"/000[1-6]-*.patch
fi

count=0
for patch in "$@"; do
    [ -f "$patch" ] || die "patch not found: $patch"
    count=$((count + 1))
done
[ "$count" -gt 0 ] || die "no patches found in $SCRIPT_DIR"

for patch in "$@"; do
    name=$(basename "$patch")
    if [ "$CHECK" -eq 1 ]; then
        git -C "$TARGET" apply --check "$patch" ||
            die "check failed for $name against $TARGET"
        echo "OK (check): $name"
    else
        git -C "$TARGET" apply --3way "$patch" ||
            die "failed to apply $name; resolve conflicts or check target branch (git -C '$TARGET' status)"
        echo "Applied: $name"
    fi
done

if [ "$CHECK" -eq 1 ]; then
    echo "All $count patch(es) apply cleanly to $TARGET"
else
    echo "Applied $count patch(es) to $TARGET"
    echo "Changes are staged; review with: git -C '$TARGET' diff --cached --stat"
fi
