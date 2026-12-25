#!/bin/sh
# Zpetne kompatibilni obalka pro deploy/container-run-access-manager.sh.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$HERE/container-run-access-manager.sh" "$@"
