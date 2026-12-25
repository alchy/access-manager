#!/bin/sh
# Postavi obraz sluzby z korene repozitare a predhreje UID-remap vrstvu (BLD-4).
#
#     deploy/container-build-access-manager.sh [tag]
#
# Spousti se JAKO UZIVATEL, pod kterym pak kontejner pobezi (rootless podman).
set -eu

TAG="${1:-localhost/access-manager:latest}"
CGROUP_MANAGER="${AM_CGROUP_MANAGER:-cgroupfs}"
KOREN=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# --format docker NENI kosmetika: v nativnim OCI formatu podman instrukci
# HEALTHCHECK zahodi a kontejner nema jak rict, ze je nezdravy.
podman --cgroup-manager "$CGROUP_MANAGER" build --format docker -t "$TAG" -f "$KOREN/Dockerfile" "$KOREN"

# BLD-4: predhrat keep-id UID-remap vrstvu ted, ne az pod TimeoutStartSec=
# pri prvnim startu systemd sluzby.
podman --cgroup-manager "$CGROUP_MANAGER" run --rm \
    --userns "keep-id:uid=1000,gid=1000" \
    --entrypoint /bin/true "$TAG"
