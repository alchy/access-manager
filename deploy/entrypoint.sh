#!/bin/sh
# Zpetne kompatibilni obalka pro deploy/container-entrypoint-access-manager.sh.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$HERE/container-entrypoint-access-manager.sh" ]; then
    exec "$HERE/container-entrypoint-access-manager.sh" "$@"
fi
exec /usr/local/bin/container-entrypoint-access-manager.sh "$@"
