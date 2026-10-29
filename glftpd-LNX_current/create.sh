#!/bin/sh
# create.sh - wrapper for create_server_key.sh
# Enables running ./create.sh directly to generate glFTPd SSL/TLS certificates.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$SCRIPT_DIR/create_server_key.sh" ]; then
    exec "$SCRIPT_DIR/create_server_key.sh" "$@"
elif [ -f "$SCRIPT_DIR/create_server_key.sh" ]; then
    exec /bin/sh "$SCRIPT_DIR/create_server_key.sh" "$@"
else
    echo "Error: create_server_key.sh not found in $SCRIPT_DIR" >&2
    exit 1
fi
