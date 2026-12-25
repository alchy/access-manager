# Obraz sluzby. Stavi se z korene repozitare:
#
#     deploy/container-build-access-manager.sh          (nebo: podman build -t access-manager .)
#
# V obrazu NENI konfigurace - ta se montuje zvenci do /etc/access-manager/conf.d.
FROM python:3.12-slim

# UID natvrdo: rootless podman mapuje hostitelskeho uzivatele na tohle cislo
# pres --userns=keep-id:uid=1000,gid=1000. Kdyby se UID posunulo, prava na
# namontovanem datovem adresari prestanou sedet.
RUN useradd --create-home --uid 1000 spravce

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY access_manager ./access_manager
RUN pip install --no-cache-dir '.[server,totp]'

# Kazdy suid/sgid nastroj jde pryc - druha vrstva za no-new-privileges.
RUN find / -xdev -perm /6000 -type f -exec chmod -s {} + 2>/dev/null || true

COPY deploy/container-entrypoint-access-manager.sh /usr/local/bin/container-entrypoint-access-manager.sh

RUN install -d -o spravce -g spravce -m 0700 /var/lib/access-manager \
 && install -d -o spravce -g spravce -m 0755 /etc/access-manager/conf.d \
 && chmod 0755 /usr/local/bin/container-entrypoint-access-manager.sh \
 && ln -sf /usr/local/bin/container-entrypoint-access-manager.sh /usr/local/bin/entrypoint.sh

USER spravce
VOLUME /var/lib/access-manager
EXPOSE 22000 22001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:22000/healthz')"

ENTRYPOINT ["/usr/local/bin/container-entrypoint-access-manager.sh"]
CMD []
