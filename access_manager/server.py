"""WSGI aplikace sluzby: bezpecnostni pater a provozni endpointy.

Poradi zpracovani pozadavku je NEPORUSITELNE (spec §3):

    puvod (peer/XFF) -> Bearer klic -> komponenta (401 bez rozdilu)
    -> origin ACL (403 a NIC dal - zadne cteni, zadny throttle)
    -> g.realm/g.store/g.component pro dal

`flask` a `waitress` se importuji az uvnitr `create_app`/`_require_server` -
modul samotny musi jit naimportovat bez extras (`pip install
'access-manager[server]'`).
"""
from __future__ import annotations

import argparse
import importlib.metadata
import signal
import sys
import threading
from ipaddress import ip_address, ip_network
from pathlib import Path

from . import log
from .config import ServiceConfig, load_config, throttle_kwargs
from .files import FileStore
from .konzole.app import (
    CONSOLE_MAX_CONTENT_LENGTH,
    SessionRegistry,
    create_console_app,
)
from .origin import resolve_origin
from .principals import Component, check_realm
from .realms import realm_root, reconcile
from .wire import group_to_wire, user_to_wire, verdict_to_wire

#: Provozni cesty projdou bez klice - jinak by si /healthz nemohl overit
#: zivotnost sam orchestrator bez tajemstvi.
_OPERATIONAL_PATHS = frozenset({"/healthz", "/readyz", "/v1/version"})

#: Stropy velikosti pozadavku a davkovych dotazu na API.
API_MAX_CONTENT_LENGTH = 256 * 1024
MAX_PRINCIPALS_CHECK = 4096
MAX_KEY_CACHE_ENTRIES = 1024


def _require_server():
    """Vrat (flask, waitress), nebo rekni JAK to doinstalovat."""
    try:
        import flask
        import waitress
    except ImportError as chybi:
        raise RuntimeError(
            "sluzba potrebuje flask a waitress: pip install 'access-manager[server]'"
        ) from chybi
    return flask, waitress




def _origin_allowed(component: Component, origin: str) -> bool:
    """Smi komponenta z tohoto puvodu? Prazdne origins = jen smycka."""
    try:
        adresa = ip_address(origin)
    except ValueError:
        return False
    if not component.origins:
        return adresa.is_loopback
    for polozka in component.origins:
        try:
            sit = ip_network(polozka, strict=False)
        except ValueError:
            continue
        if adresa in sit:
            return True
    return False


def _bearer_key(hlavicka: str) -> str | None:
    """Klic z `Authorization: Bearer <klic>`, nebo `None`."""
    prefix = "Bearer "
    if not hlavicka.startswith(prefix):
        return None
    klic = hlavicka[len(prefix):].strip()
    return klic or None


def _component_for_key(stores: dict, key: str, cache: dict):
    """Komponenta a jeji realm podle klice - linearni prohledani vsech
    realmu, s cache platnou jen dokud se generace realmu neposune.

    Vraci `(realm, komponenta)`, nebo `(None, None)` kdyz klic nikam nepatri.
    """
    zasah = cache.get(key)
    if zasah is not None:
        realm, komponenta, gen = zasah
        if realm in stores and stores[realm].generation() == gen:
            return realm, komponenta
        cache.pop(key, None)
    for realm, store in stores.items():
        komponenta = store.component_for_key(key)
        if komponenta is not None:
            if len(cache) >= MAX_KEY_CACHE_ENTRIES:
                cache.clear()
            cache[key] = (realm, komponenta, store.generation())
            return realm, komponenta
    return None, None


class _Prepinac:
    """WSGI volatelny objekt, ktery deleguje na prave platnou aplikaci.

    Listener drzi TOHLE, ne aplikaci samotnou - vymena za behu tedy nesahne
    na sokety. Rozdelane pozadavky dobehnou na stare aplikaci, nove uz jdou
    na novou. Prirazeni atributu je v CPythonu atomicke, zamek netreba.
    """

    def __init__(self, app):
        self._app = app

    def __call__(self, environ, start_response):
        return self._app(environ, start_response)

    def aktualni(self):
        return self._app

    def vymen(self, app) -> None:
        self._app = app


def _prenacti(conf_dir: Path, api: _Prepinac, konzole: _Prepinac) -> None:
    """Znovu nacte konfiguraci, dojede reconcile a vymeni obe aplikace.

    Nove aplikace se stavi PRED vymenou - kdyz je konfigurace rozbita,
    vyjimka spadne driv, nez se cehokoli dotkne, a bezi dal ta stara.
    To je cely smysl reloadu: spatny conf.d nesmi shodit bezici sluzbu.
    """
    cfg = load_config(conf_dir)

    # Listenery se za behu prevazat nedaji - sokety uz jsou navazane. Radeji
    # to rekneme nahlas, nez aby se operator divil, proc zmena nic nedela.
    stare_listenery = getattr(_prenacti, "_listenery", None)
    if stare_listenery is not None and cfg.listeners != stare_listenery:
        log.warning(
            "listeners_ignored",
            reason="zmena listeners se za behu neuplatni, chce to restart",
            running=str(stare_listenery),
        )
    else:
        _prenacti._listenery = dict(cfg.listeners)

    deklarace = [{**cfg.defaults, **d} for d in cfg.realms]
    for z in reconcile(cfg.data, deklarace):
        log.info("enrolment_issued", path=str(z.directory / "totp.txt"))

    novy_api = create_app(cfg)
    stary_registr = getattr(konzole.aktualni(), "_session_registry", None)
    nova_konzole = create_console_app(
        cfg,
        sessions=stary_registr if isinstance(stary_registr, SessionRegistry) else None,
    )

    # Relace konzole prezije RELOAD, ale ne RESTART - a je to zamer.
    # create_console_app si generuje novy secret_key, takze bez tohohle
    # radku by prenacteni konfigurace odhlasilo vsechny spravce a reload
    # by pro ne nebyl k rozeznani od restartu. Kdo chce ciste smetene
    # relace, ma restart - ten tuhle vlastnost drzi dal.
    nova_konzole.secret_key = konzole.aktualni().secret_key

    api.vymen(novy_api)
    konzole.vymen(nova_konzole)


def _zapoj_sighup(prenacti) -> None:
    """SIGHUP -> prenacteni konfigurace.

    Prace bezi PRIMO v handleru, ne ve vlakne. Pythonovsky handler neni
    C handler: bezi v hlavnim vlakne mezi instrukcemi, s GIL, takze smi
    delat I/O i stavet aplikace. Hlavni vlakno je u waitress jen accept
    smycka (pozadavky obsluhuji workeri), takze se na par desitek
    milisekund pozdrzi navazovani novych spojeni - rozdelanych pozadavku
    se to nedotkne.

    Handler NESMI pustit vyjimku ven - propadla by do rozdelaneho ramce
    hlavniho vlakna a shodila by accept smycku. Proto to siroke except.
    """
    if not hasattr(signal, "SIGHUP"):
        return

    def obsluha(_signal, _ramec):
        try:
            prenacti()
            log.info("config_reloaded")
        except Exception as chyba:  # noqa: BLE001 - sluzba nesmi spadnout
            log.warning(
                "config_reload_failed",
                reason="bezi dal ta stara konfigurace",
                error=str(chyba),
            )

    signal.signal(signal.SIGHUP, obsluha)


def create_app(cfg: ServiceConfig):
    """Postav Flask aplikaci nad realmy z `cfg` - uloziste, pipeline,
    provozni endpointy. Ukoly 5, 6 a 9 na tuhle aplikaci stavi dal."""
    flask, _waitress = _require_server()

    stores: dict[str, FileStore] = {}
    videne: set[str] = set()
    for deklarace in cfg.realms:
        if "name" not in deklarace:
            # Stejna chyba a stejne zneni jako v realms.reconcile - deklarace
            # je zmatena a start se ma zastavit driv, nez neco napulku zalozi.
            raise ValueError(f"deklarace realmu bez jmena: {deklarace!r}")
        # Normalizace na mala pismena - stejne jako v realms.reconcile, jinak
        # by "Example.com" a "example.com" zalozily dve uloziste pro jeden realm.
        jmeno = check_realm(deklarace["name"])
        if jmeno in videne:
            msg = f"realm {jmeno!r} je deklarovany dvakrat; konflikt zavira start"
            raise ValueError(msg)
        videne.add(jmeno)
        stores[jmeno] = FileStore(
            realm_root(cfg.data, jmeno),
            realm=jmeno,
            qr_ttl_days=int(
                deklarace.get("qr_ttl_days", cfg.defaults["qr_ttl_days"])
            ),
            audit_retention_days=int(
                deklarace.get(
                    "audit_retention_days", cfg.defaults["audit_retention_days"]
                )
            ),
            **throttle_kwargs(cfg),
        )

    # Cache klic -> (realm, komponenta, gen); zije po dobu aplikace, ne
    # jednoho pozadavku - proto je to uzaver, ne g.
    cache: dict[str, tuple[str, Component, int]] = {}

    app = flask.Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=API_MAX_CONTENT_LENGTH)
    log.adopt(app.logger)

    @app.errorhandler(404)
    def _not_found(_err):
        return flask.jsonify({"error": "not_found"}), 404

    @app.errorhandler(405)
    def _method_not_allowed(_err):
        return flask.jsonify({"error": "method_not_allowed"}), 405

    @app.errorhandler(413)
    def _payload_too_large(_err):
        return flask.jsonify({"error": "payload_too_large"}), 413

    @app.errorhandler(500)
    def _internal_error(_err):
        return flask.jsonify({"error": "internal_error"}), 500

    @app.before_request
    def _security_pipeline():
        if flask.request.path in _OPERATIONAL_PATHS:
            return None

        origin = resolve_origin(flask.request.environ, cfg)
        key = _bearer_key(flask.request.headers.get("Authorization", ""))
        realm = component = None
        if key is not None:
            realm, component = _component_for_key(stores, key, cache)
        if component is None:
            # Nezname i spatne jsou 401 UPLNE stejny - jinak by odpoved
            # prozradila, ktere klice existuji.
            # Klic ani hlavicka Authorization sem NIKDY nepatri - jen puvod
            # a cesta, at je 401 vubec videt v provoznim logu (spec §3).
            # Realm neni znamy (klic nesedi na zadnou komponentu), takze
            # neexistuje auditni stopa, do ktere by se to dalo zapsat -
            # tenhle radek je JEDINA stopa po takovem pokusu.
            log.info("unauthorized", origin=origin, path=flask.request.path)
            return flask.jsonify({"error": "unauthorized"}), 401

        if not _origin_allowed(component, origin):
            # 403 a NIC dal: zadny throttle, zadne parsovani tela.
            # `outcome` a `path` nesou vsechny tri druhy radku pozadavku
            # (viz `_audit_pozadavku`) - aplikace se v konzoli cte stejne
            # jako clovek a zamitnuty pokus se nema cist jinak nez ostatni.
            stores[realm].audit_event(
                kind="origin_denied", component=component.name,
                key_id=component.key_id, origin=origin,
                path=flask.request.path, outcome="denied",
            )
            return flask.jsonify({"error": "forbidden"}), 403

        flask.g.realm = realm
        flask.g.store = stores[realm]
        flask.g.component = component
        # Adresa uz je spocitana (origin ACL ji prave pouzil) - `authenticate`
        # ji potrebuje do auditu, at je z nej poznat i "odkud", ne jen "kdo".
        flask.g.origin = origin
        return None

    @app.after_request
    def _audit_pozadavku(odpoved):
        odpoved.headers.setdefault("Cache-Control", "no-store")
        odpoved.headers.setdefault("X-Content-Type-Options", "nosniff")
        # Kazdy pozadavek s platnym klicem z povolene adresy = PRAVE JEDEN
        # radek v auditu realmu. Aplikace tim ma v auditu tutez vahu jako
        # clovek: "kdy a odkud se ten klic naposledy pouzil" se cte stejne
        # jako "kdy se naposledy prihlasila hana", i za cenu radku navic.
        #
        # Dva pripady radek uz maji a druhy by byl duplicita:
        # - `origin_denied` - zapsal ho `_security_pipeline` a `g.component`
        #   se pak vubec nenastavi,
        # - verdikt `/v1/authenticate` - zapsal ho `store.authenticate`
        #   (vcetne `component`, `key_id`, `origin`) a oznacil `g.auditovano`.
        # Chyba volajiciho na `/v1/authenticate` (400) verdikt nema, takze
        # jde sem jako kazdy jiny pozadavek.
        component = flask.g.get("component")
        if component is None or flask.g.get("auditovano"):
            return odpoved
        flask.g.store.audit_event(
            kind="access", component=component.name, key_id=component.key_id,
            origin=flask.g.origin, method=flask.request.method,
            path=flask.request.path, status=odpoved.status_code,
            outcome="ok" if odpoved.status_code < 400 else "error",
        )
        return odpoved

    @app.get("/healthz")
    def _healthz():
        return flask.jsonify({"status": "ok"})

    @app.get("/readyz")
    def _readyz():
        reasons = {}
        for jmeno, store in stores.items():
            duvod = store.ready()
            if duvod is not None:
                reasons[jmeno] = duvod
        if reasons:
            return flask.jsonify({"status": "unready", "reasons": reasons}), 503
        return flask.jsonify({"status": "ok"})

    @app.get("/v1/version")
    def _version():
        return flask.jsonify({
            "api": "1",
            "build": importlib.metadata.version("access-manager"),
        })

    def _bad_request():
        # Chyba volajiciho (zdeformovane jmeno, chybejici pole) - ne verdikt.
        return flask.jsonify({"error": "bad_request"}), 400

    @app.get("/v1/users/<path:name>")
    def _user(name):
        try:
            telo = user_to_wire(flask.g.store.user(name))
        except ValueError:
            return _bad_request()
        return flask.jsonify(telo)

    @app.get("/v1/users")
    def _users():
        return flask.jsonify({"users": flask.g.store.users()})

    @app.get("/v1/groups")
    def _groups():
        return flask.jsonify({"groups": flask.g.store.groups()})

    @app.get("/v1/groups/<path:name>")
    def _group(name):
        try:
            telo = group_to_wire(name, flask.g.store.group(name))
        except ValueError:
            return _bad_request()
        return flask.jsonify(telo)

    @app.post("/v1/principals/check")
    def _principals_check():
        telo = flask.request.get_json(silent=True)
        if not isinstance(telo, dict) or not isinstance(
            telo.get("principals"), list
        ):
            return _bad_request()
        if len(telo["principals"]) > MAX_PRINCIPALS_CHECK:
            return _bad_request()
        return flask.jsonify(
            {"unknown": flask.g.store.unknown_principals(telo["principals"])}
        )

    @app.post("/v1/authenticate")
    def _authenticate():
        # Vzdy 200: ctyri tvary verdiktu jsou VYSLEDEK, ne chyba. 400 patri
        # jen volajicimu - spatny JSON, chybejici pole nebo neplatny tvar
        # jmena/ucelu (ValueError z check_identity/check_purpose).
        telo = flask.request.get_json(silent=True)
        if not isinstance(telo, dict):
            return _bad_request()
        username, credentials, purpose = (
            telo.get("username"), telo.get("credentials"), telo.get("purpose"),
        )
        if username is None or credentials is None or purpose is None:
            return _bad_request()
        # JSON dovoli i skalar (cislo, bool, seznam) tam, kde uloziste ceka
        # mapu - bez tehle kontroly by `dict(credentials or {})` uvnitr
        # store spadlo na TypeError misto slusneho 400.
        if not isinstance(credentials, dict):
            return _bad_request()
        try:
            verdikt = flask.g.store.authenticate(
                username, credentials, purpose=purpose,
                component=flask.g.component.name,
                key_id=flask.g.component.key_id,
                origin=flask.g.origin,
                # Volitelne: adresa cloveka, jak ji hlasi aplikace. Spatny
                # tvar je ValueError -> 400, stejne jako spatny ucel.
                client_origin=telo.get("client_origin"),
            )
        except ValueError:
            return _bad_request()
        flask.g.auditovano = True
        return flask.jsonify(
            verdict_to_wire(verdikt, detail=flask.g.component.detail)
        )

    @app.get("/v1/whoami")
    def _whoami():
        return flask.jsonify({
            "component": flask.g.component.name,
            "realm": flask.g.realm,
            "key_id": flask.g.component.key_id,
        })

    @app.get("/v1/generation")
    def _generation():
        return flask.jsonify({"gen": flask.g.store.generation()})

    return app


def main(argv=None):
    """Hlavni vstupni bod sluzby.

    Parsuje argumenty, nacte konfiguraci, spusti reconcile, zalozi obe Flask
    aplikace (API a konzoli), spusti konzoli v demonskem vlakne a API primo
    v hlavnim vlakne.
    """
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(
        prog="python -m access_manager.server",
        description="Spustit sluzbu s danou konfiguraci"
    )
    parser.add_argument("-c", "--config", required=True, help="Adresar s konfiguraci")

    args = parser.parse_args(argv)

    # Nacti konfiguraci. conf_dir si drzime - SIGHUP z nej cte znovu.
    conf_dir = Path(args.config)
    cfg = load_config(conf_dir)

    # Handlery zapojit HNED po konfiguraci a pred reconcile - jinak by prvni
    # radky sluzby (`enrolment_issued`) sly jeste pres logging.lastResort,
    # tedy bez formatu a na spatny proud. SIGHUP uroven ani format nemeni:
    # prehazovat handlery pod bezicimi vlakny je vic rizika nez uzitku.
    log.configure(
        level=str(cfg.log.get("level", "info")),
        fmt=str(cfg.log.get("format", "json")),
    )

    # Instancni defaults se slouci do kazde deklarace, ktera si vlastni
    # hodnotu nerekla sama - deklarace smi prebit instancni defaults,
    # ne naopak.
    deklarace = [
        {**cfg.defaults, **d} for d in cfg.realms
    ]

    # Spusti reconcile a vypise nove zavedeni
    nova = reconcile(cfg.data, deklarace)
    for z in nova:
        log.info("enrolment_issued", path=str(z.directory / "totp.txt"))

    # Zaloz aplikace - API i konzole se stavi tady, v hlavnim vlakne;
    # konzole pak jen svou serve() spousti v demonskem vlakne nize.
    # Listener drzi prepinac, ne aplikaci - SIGHUP pak vymeni jeho obsah,
    # aniz by se sahlo na sokety. Viz _Prepinac a _prenacti.
    api_prepinac = _Prepinac(create_app(cfg))
    konzole_prepinac = _Prepinac(create_console_app(cfg))
    _prenacti._listenery = dict(cfg.listeners)
    _zapoj_sighup(lambda: _prenacti(conf_dir, api_prepinac, konzole_prepinac))

    # Ziskej waitress (lazy import)
    flask, waitress = _require_server()

    # Parsuj listener stringy - "host:port" format
    # Pouzij rsplit(":") jednou - v6 nema podporu
    api_listener = cfg.listeners.get("api", "127.0.0.1:22000")
    console_listener = cfg.listeners.get("console", "127.0.0.1:22001")

    api_host, api_port_str = api_listener.rsplit(":", 1)
    console_host, console_port_str = console_listener.rsplit(":", 1)

    api_port = int(api_port_str)
    console_port = int(console_port_str)

    # waitress ve vychozim stavu (clear_untrusted_proxy_headers=True,
    # trusted_proxy=None) hlavicky X-Forwarded-* ZAHAZUJE, nez se dostanou
    # do WSGI environ. Bez tohoto prepinace by resolve_origin nikdy hlavicku
    # nevidel, spadl na peer a origin ACL i audit by u KAZDEHO pozadavku za
    # proxy merily adresu proxy - presne ta tichá porucha, pred kterou varuje
    # docs/instalace.md. Rozhodnuti o duveryhodnosti si delame sami v
    # resolve_origin (zna CIDR i hops); waitress ma jen prestat mazat.
    # trusted_proxy zamerne NEnastavujeme - jinak by waitress prepsal
    # REMOTE_ADDR a resolve_origin by prisel o skutecneho peera.
    def serve_console():
        waitress.serve(
            konzole_prepinac,
            host=console_host,
            port=console_port,
            clear_untrusted_proxy_headers=False,
            max_request_body_size=CONSOLE_MAX_CONTENT_LENGTH,
        )

    # Konzole je demon - kdyz spadne API (hlavni vlakno), proces skonci
    # cely, nezustane napulku bezici proces bez API. Ctrl+C/SIGTERM ukonci
    # waitress.serve v hlavnim vlakne prirozene, bez zadneho .join().
    konzole_vlakno = threading.Thread(target=serve_console, daemon=True)
    konzole_vlakno.start()

    # API bezi primo v hlavnim vlakne - zadne druhe vlakno, zadny join.
    # clear_untrusted_proxy_headers=False: viz komentar u serve_console vyse.
    waitress.serve(
        api_prepinac,
        host=api_host,
        port=api_port,
        clear_untrusted_proxy_headers=False,
        max_request_body_size=API_MAX_CONTENT_LENGTH,
    )


if __name__ == "__main__":
    main()
