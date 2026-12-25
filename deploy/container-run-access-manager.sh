#!/bin/sh
# Spusti sluzbu v kontejneru (rootless podman).
#
# Vsechny parametry maji vychozi hodnotu a jdou prebit promennou prostredi
# nebo prepinacem; systemd unit `access-manager-container.service` vola tenhle
# skript s `--foreground`, takze provoz a rucni spusteni se nemuzou rozejit.
#
#     deploy/container-run-access-manager.sh --help
set -eu

IMAGE="${AM_IMAGE:-localhost/access-manager:latest}"
NAME="${AM_NAME:-access-manager}"
DOMOV="${HOME:-/www/access-manager}"
CONF="${AM_CONF:-$DOMOV/conf.d}"
DATA="${AM_DATA:-$DOMOV/.access-manager}"
LOGDIR="${AM_LOG:-$DOMOV/logs}"
NETWORK="${AM_NETWORK:-am-net}"
IP="${AM_IP:-10.89.0.2}"
CGROUP_MANAGER="${AM_CGROUP_MANAGER:-cgroupfs}"
API_PORT="${AM_API_PORT:-22000}"
CONSOLE_PORT="${AM_CONSOLE_PORT:-22001}"
BIND="${AM_BIND:-127.0.0.1}"
PIDS_LIMIT="${AM_PIDS_LIMIT:-128}"
MEMORY_LIMIT="${AM_MEMORY:-512m}"
TZ_ZONA="${AM_TZ:-}"
FOREGROUND=0

napoveda() {
    cat <<'NAPOVEDA'
Pouziti: access-manager-container [prepinace]

  --image TAG          obraz (AM_IMAGE)          [localhost/access-manager:latest]
  --name JMENO         jmeno kontejneru (AM_NAME)          [access-manager]
  --conf CESTA         conf.d na hostiteli (AM_CONF)       [$HOME/conf.d]
  --data CESTA         datovy adresar (AM_DATA)            [$HOME/.access-manager]
  --log CESTA          adresar logu (AM_LOG)               [$HOME/logs]
  --network JMENO      podman sit (AM_NETWORK)             [am-net]
  --ip ADRESA          pevna adresa kontejneru (AM_IP)     [10.89.0.2]
  --api-port PORT      port API na hostiteli (AM_API_PORT) [22000]
  --console-port PORT  port konzole (AM_CONSOLE_PORT)      [22001]
  --bind ADRESA        na co publikovat (AM_BIND)          [127.0.0.1]
  --pids-limit N       strop procesu (AM_PIDS_LIMIT)       [128]
  --memory LIMIT       strop pameti (AM_MEMORY)            [512m]
  --tz ZONA            casova zona kontejneru (AM_TZ)      [UTC]
  --foreground         nedemonizovat (pro systemd)
  --help

Porty se publikuji na 127.0.0.1, tedy JEN pro tenhle stroj. Ven z nej nevede
nic - pred sluzbu patri reverzni proxy s TLS, viz docs/install-container.md.

conf.d MUSI existovat a obsahovat aspon jeden *.json: bez nej kontejner
nenastartuje.
NAPOVEDA
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        --conf) CONF="$2"; shift 2 ;;
        --data) DATA="$2"; shift 2 ;;
        --log) LOGDIR="$2"; shift 2 ;;
        --network) NETWORK="$2"; shift 2 ;;
        --ip) IP="$2"; shift 2 ;;
        --api-port) API_PORT="$2"; shift 2 ;;
        --console-port) CONSOLE_PORT="$2"; shift 2 ;;
        --bind) BIND="$2"; shift 2 ;;
        --pids-limit) PIDS_LIMIT="$2"; shift 2 ;;
        --memory) MEMORY_LIMIT="$2"; shift 2 ;;
        --tz) TZ_ZONA="$2"; shift 2 ;;
        --foreground) FOREGROUND=1; shift ;;
        --help|-h) napoveda; exit 0 ;;
        *) echo "neznamy prepinac: $1" >&2; napoveda >&2; exit 2 ;;
    esac
done

[ -d "$DATA" ] || { echo "datovy adresar neexistuje: $DATA" >&2; exit 1; }
[ -d "$CONF" ] || { echo "conf.d neexistuje: $CONF" >&2; exit 1; }
ls "$CONF"/*.json >/dev/null 2>&1 || { echo "v $CONF neni zadny *.json" >&2; exit 1; }
mkdir -p "$LOGDIR"

# RUN-4: overit pritomnost obrazu DRIV, nez smazeme predchozi kontejner.
if ! podman --cgroup-manager "$CGROUP_MANAGER" image exists "$IMAGE"; then
    echo "obraz $IMAGE v ulozisti tohoto uzivatele neexistuje (sestavte jej pres container-build-access-manager.sh)" >&2
    exit 1
fi

# Sit se zaklada idempotentne (SVC-6: vsude stejny --cgroup-manager).
podman --cgroup-manager "$CGROUP_MANAGER" network exists "$NETWORK" \
    || podman --cgroup-manager "$CGROUP_MANAGER" network create "$NETWORK" >/dev/null

# Zbytek po predchozim behu.
podman --cgroup-manager "$CGROUP_MANAGER" rm -f "$NAME" >/dev/null 2>&1 || true

set -- \
    --rm \
    --init \
    --name "$NAME" \
    --network "$NETWORK" \
    --ip "$IP" \
    --publish "$BIND:$API_PORT:22000" \
    --publish "$BIND:$CONSOLE_PORT:22001" \
    --userns "keep-id:uid=1000,gid=1000" \
    --volume "$CONF:/etc/access-manager/conf.d:ro,Z,nosuid,nodev,noexec" \
    --volume "$DATA:/var/lib/access-manager:Z,nosuid,nodev,noexec" \
    --log-driver k8s-file \
    --log-opt "path=$LOGDIR/access-manager.log" \
    --log-opt max-size=10m \
    --stop-timeout 15 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=32m

# V system.slice (systemovy systemd unit s --cgroup-manager cgroupfs) hlida limity
# samotna systemd jednotka (MemoryMax=512M, TasksMax=128); crun by v system.slice
# narazil na root-owned nadrazenou skupinu. V user slice (CGROUP_MANAGER=systemd)
# predame limity i primo podmanu.
if [ "$CGROUP_MANAGER" = "systemd" ]; then
    [ -z "$PIDS_LIMIT" ] || set -- "$@" --pids-limit "$PIDS_LIMIT"
    [ -z "$MEMORY_LIMIT" ] || set -- "$@" --memory "$MEMORY_LIMIT"
fi

[ -z "$TZ_ZONA" ] || set -- "$@" --env "TZ=$TZ_ZONA"
[ "$FOREGROUND" -eq 1 ] || set -- "$@" --detach

exec podman --cgroup-manager "$CGROUP_MANAGER" run "$@" "$IMAGE"
