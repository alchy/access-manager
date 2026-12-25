#!/bin/sh
# Pripravi stroj na provoz access-manageru v kontejneru. Spousti se JAKO ROOT,
# ale vysledkem je sluzba, ktera rootem nebezi.
#
#     sudo deploy/container-install-access-manager.sh [--user JMENO] [--home CESTA]
#
# Co udela:
#   1. zalozi uzamceneho systemoveho uzivatele (nologin) a adresare conf.d/data/logs
#   2. deleguje mu neprekryvajici se blok subuid/subgid (65536 ID)
#   3. zapne linger
#   4. nainstaluje container-run-access-manager.sh a systemd unit
#
# Idempotentni: co uz existuje, necha byt.
set -eu

UZIVATEL=access-manager
DOMOV=""
KOREN=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

while [ "$#" -gt 0 ]; do
    case "$1" in
        --user) UZIVATEL="$2"; shift 2 ;;
        --home) DOMOV="$2"; shift 2 ;;
        --help|-h) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "neznamy prepinac: $1" >&2; exit 2 ;;
    esac
done
[ -n "$DOMOV" ] || DOMOV="/www/$UZIVATEL"

[ "$(id -u)" -eq 0 ] || { echo "spustte jako root" >&2; exit 1; }
command -v podman >/dev/null || { echo "podman neni nainstalovan (dnf install podman)" >&2; exit 1; }

# --- 1. uzivatel a adresare ----------------------------------------------
if ! id "$UZIVATEL" >/dev/null 2>&1; then
    useradd --system --home-dir "$DOMOV" --create-home --shell /usr/sbin/nologin \
            --comment "access-manager service" "$UZIVATEL"
    passwd -l "$UZIVATEL" >/dev/null 2>&1 || true
    echo "zalozen uzivatel $UZIVATEL"
fi
UID_UZ=$(id -u "$UZIVATEL")

for D in "$DOMOV/conf.d" "$DOMOV/conf.d/realms" "$DOMOV/.access-manager" "$DOMOV/logs"; do
    install -d -o "$UZIVATEL" -g "$UZIVATEL" -m 0700 "$D"
done
echo "adresare v $DOMOV pripraveny"

# --- 2. neprekryvajici se subuid/subgid (HST-2) --------------------------
next_subid_start() {
    awk -F: '
        BEGIN { max = 100000 }
        NF >= 3 {
            end = $2 + $3
            if (end > max) max = end
        }
        END {
            rem = max % 65536
            if (rem != 0) max = max + (65536 - rem)
            print max
        }
    ' /etc/subuid /etc/subgid 2>/dev/null
}

if ! grep -q "^$UZIVATEL:" /etc/subuid 2>/dev/null; then
    START_ID=$(next_subid_start)
    END_ID=$((START_ID + 65535))
    usermod --add-subuids "${START_ID}-${END_ID}" --add-subgids "${START_ID}-${END_ID}" "$UZIVATEL"
    echo "delegovany subuid/subgid ${START_ID}-${END_ID} pro $UZIVATEL"
fi

# --- 3. linger ------------------------------------------------------------
loginctl enable-linger "$UZIVATEL"
echo "linger zapnut ($(loginctl show-user "$UZIVATEL" --property=Linger))"

# --- 4. skript a unit -----------------------------------------------------
install -m 0755 "$KOREN/deploy/container-run-access-manager.sh" /usr/local/bin/access-manager-container

sed -e "s#XDG_RUNTIME_DIR=/run/user/980#XDG_RUNTIME_DIR=/run/user/$UID_UZ#" \
    -e "s#DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/980/bus#DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$UID_UZ/bus#" \
    -e "s#user@980.service#user@$UID_UZ.service#g" \
    -e "s#^User=access-manager\$#User=$UZIVATEL#" \
    -e "s#^Group=access-manager\$#Group=$UZIVATEL#" \
    -e "s#^Environment=HOME=/www/access-manager\$#Environment=HOME=$DOMOV#" \
    "$KOREN/deploy/access-manager-container.service" \
    > /etc/systemd/system/access-manager-container.service
chmod 0644 /etc/systemd/system/access-manager-container.service

mkdir -p /etc/sysconfig
if [ ! -f /etc/sysconfig/access-manager-container ]; then
    cat > /etc/sysconfig/access-manager-container <<SYSCONFIG
# Prebiti parametru pro access-manager-container.service (nesmi obsahovat tajemstvi, CFG-3).
# Vychozi hodnoty jsou v /usr/local/bin/access-manager-container (--help).
#AM_IMAGE=localhost/access-manager:latest
#AM_CONF=$DOMOV/conf.d
#AM_DATA=$DOMOV/.access-manager
#AM_LOG=$DOMOV/logs
#AM_API_PORT=22000
#AM_CONSOLE_PORT=22001
#AM_BIND=127.0.0.1
#AM_IP=10.89.0.2
#AM_PIDS_LIMIT=128
#AM_MEMORY=512m
#AM_TZ=Europe/Prague
SYSCONFIG
    chmod 0644 /etc/sysconfig/access-manager-container
fi

systemctl daemon-reload
echo
echo "hotovo. Dal:"
echo "  1) konfigurace do $DOMOV/conf.d (service.json, realms/*.json)"
echo "  2) obraz:  sudo -u $UZIVATEL -H XDG_RUNTIME_DIR=/run/user/$UID_UZ $KOREN/deploy/container-build-access-manager.sh"
echo "  3) start:  systemctl enable --now access-manager-container"
echo "  4) pred sluzbu postavte reverzni proxy s TLS - porty jsou jen na 127.0.0.1"
