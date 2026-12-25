#!/bin/sh
# Zpetne kompatibilni obalka pro deploy/container-install-access-manager.sh.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$HERE/container-install-access-manager.sh" "$@"
