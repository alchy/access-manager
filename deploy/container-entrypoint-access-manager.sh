#!/bin/sh
# Vstupni bod kontejneru.
#
# Jedina vec, ktera v kontejneru neni, je konfigurace - ta se montuje zvenci.
# V provozu MUSI byt v /etc/access-manager/conf.d aspon jeden *.json; dummy
# rezim na hrani se povoli jen explicitne pres AM_ALLOW_DUMMY=1 (CFG-4).
set -eu

CONF="${ACCESS_MANAGER_CONF:-/etc/access-manager/conf.d}"

# Docasne soubory na zapisovatelny datovy svazek (RUN-8), s pravy 0700.
if [ -d /var/lib/access-manager ] && [ -w /var/lib/access-manager ]; then
    export TMPDIR=/var/lib/access-manager/.tmp-access-manager
    mkdir -p -m 0700 "$TMPDIR"
    chmod 0700 "$TMPDIR"
fi

# Cokoli za prikazem se spusti misto sluzby - pro ladeni (`podman run ... sh`).
if [ "$#" -gt 0 ]; then
    exec "$@"
fi

if ls "$CONF"/*.json >/dev/null 2>&1; then
    exec python -m access_manager.server -c "$CONF"
fi

if [ "${AM_ALLOW_DUMMY:-0}" != "1" ]; then
    echo "chyba: v $CONF neni zadny *.json (pro zamerne spusteni dummy konfigurace nastavte AM_ALLOW_DUMMY=1)" >&2
    exit 1
fi

# --- dummy defaults (jen pri AM_ALLOW_DUMMY=1) ----------------------------
CONF="${TMPDIR:-/tmp}/access-manager-conf.d"
mkdir -p -m 0700 "$CONF/realms"

cat > "$CONF/service.json" <<'JSON'
{ "data": "/var/lib/access-manager",
  "listeners": { "api": "0.0.0.0:22000", "console": "0.0.0.0:22001" },
  "trusted_proxies": [],
  "hops": 1,
  "console_secure_cookie": false,
  "defaults": { "qr_ttl_days": 14, "audit_retention_days": 90 },
  "throttle": { "attempts": 5, "window_s": 60 } }
JSON

cat > "$CONF/realms/example.local.json" <<'JSON'
{ "name": "example.local", "admins": ["admin"] }
JSON

cat >&2 <<'VAROVANI'
================================================================================
POZOR: v /etc/access-manager/conf.d nebyla zadna konfigurace, bezim na DUMMY.

  realm            example.local, spravce "admin"
  naslouchani      0.0.0.0:22000 (API), 0.0.0.0:22001 (konzole)
  trusted_proxies  prazdne  -> origin ACL pusti jen smycku
  Secure cookie    vypnuta  -> relace konzole snese i hole HTTP

Na hrani to staci, do provozu ne. Namontujte vlastni conf.d:

  -v /cesta/ke/conf.d:/etc/access-manager/conf.d:ro
================================================================================
VAROVANI

exec python -m access_manager.server -c "$CONF"
