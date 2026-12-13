#!/bin/sh
set -e

DATA_DIR="${TRUSTVAULT_DATA:-/data}"
if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    chown -R 10001:10001 "$DATA_DIR"
    exec setpriv --reuid=10001 --regid=10001 --clear-groups "$@"
fi

exec "$@"
