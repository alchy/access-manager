"""Souborove uloziste.

NENI to atrapa pro testy: je to skutecne uloziste, ktere si vevnitr drzi sama
sluzba. Tytez testy tak bezi proti obema zapojenim.

Ven se `FileStore` nevystavuje. Kdyby si ho aplikace mohla vzit primo,
obejde tim origin ACL, omezovani pokusu i auditni stopu - a udela to, protoze
je to jednodussi. Aplikace dostane `Access`, spravcovsky nastroj `Admin`.

Format navazuje na to, co uz zaklada `python -m viewbase.admin adduser`:

    HOME/
      user-jindrich/totp.secret     tajemstvi (0600)
      user-jindrich/totp.uri        URI pro autentikator
      user-jindrich/totp.txt        QR jako text - `cat` na hlave bez obrazovky
      user-jindrich/used.json       spotrebovane kroky, per ucel
      user-jindrich/disabled        kdyz je clovek docasne vypnuty
      groups.json                   {"ucetni": {"members": [...], "includes": [...]}}
"""
from __future__ import annotations

import fcntl
import functools
import hashlib
import hmac
import inspect
import ipaddress
import json
import os
import secrets
import shutil
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .audit import append_event
from .principals import (
    AUTOMATIC_GROUPS,
    ISSUER,
    MAX_NAME_LENGTH,
    PUBLIC,
    RESERVED_GROUPS,
    RETIRED_GROUPS,
    Component,
    Enrolment,
    Group,
    User,
    check_identity,
    check_name,
)
from .purpose import check_purpose
from .verdicts import Verdict

#: Kde skupiny bydli. Jeden soubor, protoze zatim staci jeden.
GROUPS = "groups.json"

#: Kde komponenty (aplikace) bydli. Jeden soubor, protoze zatim staci jeden.
COMPONENTS = "components.json"

#: Kolik kroku dozadu a dopredu se kod jeste uzna. Hodiny telefonu se rozchazi.
WINDOW = 1

#: Prava. Tajemstvi je citelne jen vlastnikem a adresar se ani neda projit.
FILE_MODE = 0o600
DIR_MODE = 0o700

#: Zamek vedle dat. Jeden na cely adresar: sporu je malo a spravnost je
#: videt na prvni pohled. fcntl je POSIXovy - Windows tu nikdy nebyl cil.
LOCK = ".lock"

#: Cislo generace. Zvedne ho kazdy administrativni zapis; cteni ho jen cte.
GEN = "gen"

#: Omezovani pokusu. Soubor v adresari identity.
THROTTLE = "throttle.json"

#: Soubory jednoho povereni: pouziva revoke_credential i revoke_admin_credential,
#: i uklid pred novym parovanim, kdyz po preruseni zbyde osireny QR bez tajemstvi.
CREDENTIAL_ARTEFACTS = (
    "totp.secret",
    "totp.uri",
    "totp.txt",
    "totp.issued",
    "totp.paired",
    "used.json",
)

#: Prefixy adresaru podle role.
USER_PREFIX = "user-"
ADMIN_PREFIX = "admin-"


def _zapis(metoda):
    """Zapisova metoda uloziste: ODMITNUTY zapis je v auditu taky.

    Uspesny zapis si audituje metoda sama (s `outcome="ok"` z `_audit`).
    Kdyz ale skonci `ValueError` - neexistujici jmeno, posledni spravce,
    rozsah, ktery aplikace nema - driv se nezapsalo nic a ze stopy neslo
    poznat, ze se o zmenu nekdo pokusil. Plati pro konzoli i pro knihovnu
    na serveru, proto je to tady a ne v konzoli.

    Argumenty se zapisuji pod jmeny parametru, protoze jen tak jde odmitnuty
    zapis precist stejne jako uspesny. Jedina vyjimka je `origin`
    u `add_origin`/`remove_origin`: to je rozsah aplikace a pole `origin`
    patri adrese aktora, takze jde pod `range`. Hodnoty jsou jmena a rozsahy,
    zadna tajemstvi; delka je omezena, protoze vstup muze byt cokoli.
    """
    podpis = inspect.signature(metoda)

    @functools.wraps(metoda)
    def obal(self, *args, **kwargs):
        try:
            return metoda(self, *args, **kwargs)
        except ValueError as chyba:
            try:
                svazane = podpis.bind(self, *args, **kwargs).arguments
            except TypeError:
                svazane = {}
            pole = {
                ("range" if klic == "origin" else klic): str(hodnota)[:200]
                for klic, hodnota in svazane.items()
                if klic != "self" and isinstance(hodnota, (str, bool, int))
            }
            self._audit(
                kind="write", actor=self.actor, op=metoda.__name__, **pole,
                outcome="denied", error=str(chyba)[:500],
            )
            raise

    return obal


class FileStore:
    """Identita a politika ze souboru pod jednim adresarem."""

    def __init__(
        self,
        root,
        *,
        realm: str | None = None,
        qr_ttl_days: int = 14,
        audit_retention_days: int = 90,
        actor: str = "operator",
        origin: str | None = None,
        throttle_attempts: int = 5,
        throttle_window_s: int = 60,
        throttle_max_lock_s: int = 86400,
        throttle_reset_after_s: int = 86400,
        throttle_name_attempts: int = 20,
        throttle_name_max_lock_s: int = 3600,
    ) -> None:
        self.home = Path(root).expanduser()
        self.realm = realm
        self.qr_ttl_days = qr_ttl_days
        self.audit_retention_days = audit_retention_days
        self.actor = actor
        # Odkud aktor jedna - konzole sem dava adresu prihlaseneho spravce.
        # Knihovna na serveru (ssh, reconcile) zadnou nema a pole se nepise.
        self.origin = origin
        self.throttle_attempts = throttle_attempts
        self.throttle_window_s = throttle_window_s
        self.throttle_max_lock_s = throttle_max_lock_s
        self.throttle_reset_after_s = throttle_reset_after_s
        self.throttle_name_attempts = throttle_name_attempts
        self.throttle_name_max_lock_s = throttle_name_max_lock_s

    def _dir(self, prefix: str, name: str) -> Path:
        """Cesta k adresari identifikujici se podle prefixu a jmena."""
        return self.home / f"{prefix}{name}"

    def audit_event(self, **pole) -> None:
        """Vstup pro sluzbu a konzoli. NIKDY tajemstvi, kody, klice.

        Verejny obal nad _audit: zapisuje auditni udalost dostupnou sluzbe
        i jeho klientum.
        """
        self._audit(**pole)

    def _audit(self, **pole) -> None:
        """Zapis jednu auditni udalost. Smi bezet i pod `_locked` - append
        nezamyka, jen appendem O_APPEND.

        Domov si zalozi sam (stejne jako `_write_table`): "neznamy uzivatel"
        se overuje i proti realmu, ktery jeste nikdo nezalozil.
        """
        _ensure_root(self.home)
        self.home.mkdir(parents=True, mode=DIR_MODE, exist_ok=True)
        # Adresa aktora patri ke kazde udalosti, kterou tohle uloziste zapise
        # jeho jmenem - zapis spravce bez "odkud" se v auditu neda precist.
        # Udalost, ktera adresu nese sama (overeni, pozadavek aplikace), ma
        # prednost.
        if self.origin and "origin" not in pole:
            pole["origin"] = self.origin
        # Zapis, ktery do auditu dosel normalni cestou, probehl. Odmitnuty
        # zapis sem posila `_zapis` s `outcome="denied"`.
        if pole.get("kind") == "write":
            pole.setdefault("outcome", "ok")
        udalost = {"t": datetime.now(UTC).isoformat(timespec="seconds"), **pole}
        append_event(self.home, udalost, self.audit_retention_days)

    # == cteni =============================================================

    def user(self, name: str) -> User | None:
        name = check_identity(name)
        directory = self._dir(USER_PREFIX, name)
        if not directory.is_dir():
            return None
        groups = {f"group:{g}" for g in self._groups_of(name)}
        return User(
            name=name,
            subject_id=f"user:{name}",
            enabled=not (directory / "disabled").exists(),
            # `group:public` je jediny automaticky principal. `group:users`
            # ("kdokoli prihlaseny") se pridavat prestalo - viz RETIRED_GROUPS.
            principals=frozenset({f"user:{name}", PUBLIC, *groups}),
        )

    def users(self) -> list[str]:
        return sorted(
            d.name[len(USER_PREFIX):]
            for d in self.home.glob(f"{USER_PREFIX}*")
            if d.is_dir()
        )

    def groups(self) -> list[str]:
        return sorted(self._table())

    def group(self, name: str) -> Group | None:
        name = check_name(name)
        data = self._table().get(name)
        if data is None:
            return None
        return Group(
            name=name,
            members=tuple(sorted(data.get("members", ()))),
            includes=tuple(sorted(data.get("includes", ()))),
        )

    def components(self) -> list[Component]:
        """Vsechny registrovane komponenty v realmu, setridene podle jmena."""
        data = self._components_table()
        result = []
        for name, info in sorted(data.get("components", {}).items()):
            result.append(
                Component(
                    name=name,
                    key_id=info["key_id"],
                    key_hash=info["key_hash"],
                    origins=tuple(info.get("origins", ())),
                    detail=bool(info.get("detail", False)),
                )
            )
        return result

    def component_for_key(self, key: str) -> Component | None:
        """Komponenta patrici k otisku klice. Konstantni cas pres hmac."""
        if not key.startswith("am_"):
            return None
        key_hash = hashlib.sha256(key.encode()).hexdigest()

        data = self._components_table()
        for name, info in data.get("components", {}).items():
            stored_hash = info.get("key_hash", "")
            if hmac.compare_digest(key_hash, stored_hash):
                return Component(
                    name=name,
                    key_id=info["key_id"],
                    key_hash=stored_hash,
                    origins=tuple(info.get("origins", ())),
                    detail=bool(info.get("detail", False)),
                )
        return None

    def generation(self) -> int:
        """Cislo generace: zvedne ho kazdy administrativni zapis. Cache plati,
        dokud se nehne."""
        path = self.home / GEN
        return int(path.read_text(encoding="utf-8")) if path.is_file() else 0

    def unknown_principals(self, names) -> list[str]:
        """Ktere z principalu NEEXISTUJI - hromadne, kvuli startu instance.

        Zdeformovane jmeno je "neznamy", ne vyjimka: kontrola deklarace ma
        vyjmenovat vsechno spatne najednou, ne spadnout na prvnim preklepu.
        Tabulka skupin se nacte jednou pro cely davkovy dotaz.
        """
        groups = self._table()
        return sorted({
            str(p) for p in names
            if not self._principal_exists(str(p), groups=groups)
        })

    def _principal_exists(
        self, principal: str, *, groups: dict | None = None
    ) -> bool:
        # Automaticky principal existuje vzdycky, i kdyz ho zadna tabulka nenese.
        # Vyslouzily (`group:users`) UZ NE: ACL, ktere ho porad jmenuje, ma byt
        # vypsane jako neznamy principal, ne tise sedet na nikom.
        if principal in {f"group:{g}" for g in AUTOMATIC_GROUPS}:
            return True
        kind, _, name = principal.partition(":")
        try:
            if kind == "user":
                name = check_identity(name)
            else:
                name = check_name(name)
        except ValueError:
            return False
        if kind == "group":
            table = self._table() if groups is None else groups
            return name in table
        if kind == "user":
            return self._dir(USER_PREFIX, name).is_dir()
        return False

    def ready(self) -> str | None:
        """`None` znamena pripraveno; jinak duvod. Zrcadli budouci /readyz.

        Neexistujici domov je duvod: sluzba se spatne pripojenym svazkem ma
        rict "nejsem", ne obsluhovat prazdno a vsem odpovidat `unknown_user`.
        Cesta na hostiteli se do duvodu nevypisuje (verejny /readyz).
        """
        if not self.home.is_dir():
            return "uloziste neexistuje"
        try:
            self._table()
        except (OSError, json.JSONDecodeError) as chyba:
            return f"{GROUPS} nejde precist: {chyba}"
        try:
            self._components_table()
        except (OSError, json.JSONDecodeError) as chyba:
            return f"{COMPONENTS} nejde precist: {chyba}"
        try:
            self.generation()
        except (OSError, ValueError) as chyba:
            return f"{GEN} nejde precist: {chyba}"
        return None

    # == platnost ==========================================================

    def _enrolment_expired(self, directory: Path) -> bool:
        """Nesparovane zavedeni po TTL. Bez `totp.issued` nikdy neexpiruje."""
        if (directory / "totp.paired").is_file():
            return False
        issued = directory / "totp.issued"
        if not issued.is_file():
            return False
        try:
            vydano = int(issued.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            # Poskozeny/prazdny soubor (napr. pad uprostred zapisu) neni
            # duvod, aby prihlaseni spadlo vyjimkou - musi dostat verdikt.
            # Fail-closed (expired) je bezpecnejsi nez fail-open a stav se
            # sam spravi: revoke_credential + pair napisou novy totp.issued.
            return True
        return time.time() - vydano > self.qr_ttl_days * 86400

    def enrolment_days_left(self, directory: Path) -> int:
        """Kolik dni zbyva nesparovanemu parovacimu tokenu; nikdy zaporne.

        Konzole si to driv pocitala sama, a to DVAKRAT - jednou u lidi,
        jednou u spravcu - vlastnim zaokrouhlenim vedle `_enrolment_expired`.
        Tri vypocty teze veci se drive nebo pozdeji rozejdou; tohle je jeden.

        Poskozeny `totp.issued` znamena nula - stejny fail-closed jako
        `_enrolment_expired`, at obe odpovedi drzi spolu.
        """
        issued = directory / "totp.issued"
        if not issued.is_file():
            return 0
        try:
            vydano = int(issued.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            return 0
        return max(0, int(self.qr_ttl_days - (time.time() - vydano) // 86400))

    def enrolment_expired(self, directory: Path) -> bool:
        """Verejny obal nad `_enrolment_expired` pro konzoli.

        Konzole potrebuje TUTEZ odpoved, jakou dostane prihlaseni - jinak
        ukazuje QR a tajemstvi k zavedeni, ktere uz `authenticate` odmita
        s `expired`.
        """
        return self._enrolment_expired(directory)

    def _complete_pairing(self, directory: Path) -> None:
        """Prvni uspesne prihlaseni: QR uz neni co ukazovat.

        Tajemstvi zustava a overuje dal; mizi jen jeho zobrazitelna podoba.
        """
        if (directory / "totp.paired").is_file():
            return
        with _locked(self.home):
            if (directory / "totp.paired").is_file():
                return
            if not (directory / "totp.secret").is_file():
                # Identita mezitim zmizela (remove_user) nebo byla odvolana
                # (revoke_credential) - neni co dokoncovat.
                return
            _write(directory / "totp.paired", str(int(time.time())))
            (directory / "totp.uri").unlink(missing_ok=True)
            (directory / "totp.txt").unlink(missing_ok=True)

    # == omezovani pokusu ==================================================
    #
    # Klic je DVOJICE jmeno a adresa klienta. Neuspechy z jedne adresy brzdi
    # tu adresu, ne cloveka: kdo hada cizi kod, zamyka sam sebe a majitel uctu
    # se ze sve adresy prihlasi dal. Zamek se s kazdou dalsi serii zdvojnasobi
    # (`window_s`, 2x, 4x ... az `max_lock_s`) a neuspechy se nezapominaji po
    # minute - driv stacilo zustat na ctyrech pokusech za okno a omezeni
    # neprislo nikdy. Nuluje je uspech z te adresy nebo `reset_after_s` klidu.
    #
    # Adresu klienta zna sluzba jen tehdy, kdyz ji dostane: u uzivatele ji
    # hlasi aplikace (`client_origin`), u spravce ji meri proxy pred konzoli.
    # Bez ni plati puvodni pevne okno na jmeno - stupnovany zamek na jmeno
    # by znamenal, ze pet pokusu denne zamkne ciziho cloveka na cely den.
    #
    # U uzivatele (jeden kod, sance 3 z milionu na pokus) je nad adresami
    # jeste POMALE pocitadlo na jmeno: kdo strida adresy, ma kazdou zvlast,
    # a s vlastnim rozsahem IPv6 by jich mel tisice. U spravce (dva kody po
    # sobe) tohle pocitadlo neni - hadani tam nehrozi a slouzilo by jen
    # k zamykani.

    def _throttled(
        self, directory: Path, key: str | None, name_cap: bool,
    ) -> int | None:
        """Kolik sekund jeste tahle dvojice ceka - nebo None. Cteni bez zamku."""
        state = _read_throttle(directory / THROTTLE)
        now = _now()
        waits = []
        if key is None:
            plain = state["plain"]
            left = plain["since"] + self.throttle_window_s - now
            if plain["failures"] >= self.throttle_attempts and left > 0:
                waits.append(left)
        else:
            entry = state["addresses"].get(key)
            if entry and entry["until"] > now:
                waits.append(entry["until"] - now)
        if name_cap and state["name"]["until"] > now:
            waits.append(state["name"]["until"] - now)
        return max(waits) if waits else None

    def _record_failure(
        self, directory: Path, key: str | None, name_cap: bool,
    ) -> dict:
        """Zapocitej neuspech. Vraci pole pro audit, kdyz tim nastal zamek.

        Pocita se jen neuspech EXISTUJICI identity (bad_code/replay) -
        neexistujici jmeno pocitadlo nezveda.
        """
        lock: dict = {}
        with _locked(self.home):
            cesta = directory / THROTTLE
            state = _read_throttle(cesta)
            now = _now()
            reset = self.throttle_reset_after_s
            addresses = {
                k: e for k, e in state["addresses"].items()
                if e["until"] > now or e["last"] + reset > now
            }
            if key is None:
                plain = state["plain"]
                if plain["since"] + self.throttle_window_s <= now:
                    plain = {"since": now, "failures": 0}
                plain["failures"] += 1
                state["plain"] = plain
            else:
                entry = addresses.get(key) or {
                    "failures": 0, "level": 0, "until": 0, "last": now,
                }
                entry["failures"] += 1
                entry["last"] = now
                if entry["failures"] >= self.throttle_attempts:
                    entry["level"] += 1
                    seconds = _lock_seconds(
                        self.throttle_window_s, entry["level"],
                        self.throttle_max_lock_s,
                    )
                    entry["until"] = now + seconds
                    entry["failures"] = 0
                    lock = {"lock_scope": "address", "lock_level": entry["level"],
                            "lock_s": seconds}
                addresses[key] = entry
                # Strop poctu adres: kdo je strida, nesmi soubor nafukovat.
                # Vyhazuje se nejstarsi; stridani stejne chyti pocitadlo jmena.
                while len(addresses) > MAX_THROTTLE_ADDRESSES:
                    del addresses[min(addresses, key=lambda k: addresses[k]["last"])]
                if name_cap:
                    name = state["name"]
                    if name["since"] + reset <= now:
                        level = name["level"] if name["until"] + reset > now else 0
                        name = {"failures": 0, "level": level, "until": name["until"],
                                "since": now}
                    name["failures"] += 1
                    if name["failures"] >= self.throttle_name_attempts:
                        name["level"] += 1
                        seconds = _lock_seconds(
                            self.throttle_window_s, name["level"],
                            self.throttle_name_max_lock_s,
                        )
                        name["until"] = now + seconds
                        name["failures"] = 0
                        name["since"] = now
                        lock = {"lock_scope": "name", "lock_level": name["level"],
                                "lock_s": seconds}
                    state["name"] = name
            state["addresses"] = addresses
            _replace(cesta, json.dumps(state))
        return lock

    def _clear_throttle(self, directory: Path, key: str | None) -> None:
        """Uspech: zapomen neuspechy TEHLE adresy. Ostatni adresy a pomale
        pocitadlo jmena zustavaji - cizi pokusy uspechem majitele nezmizi."""
        cesta = directory / THROTTLE
        if not cesta.is_file():
            return
        with _locked(self.home):
            state = _read_throttle(cesta)
            if key is None:
                state["plain"] = {"since": 0, "failures": 0}
            else:
                state["addresses"].pop(key, None)
            now = _now()
            idle = (
                not state["addresses"] and not state["plain"]["failures"]
                and not state["name"]["failures"] and state["name"]["until"] <= now
                and state["name"]["level"] == 0
            )
            if idle:
                cesta.unlink(missing_ok=True)
            else:
                _replace(cesta, json.dumps(state))

    # == overeni ===========================================================

    def authenticate(
        self,
        username: str,
        credentials,
        *,
        purpose: str,
        component: str | None = None,
        key_id: str | None = None,
        origin: str | None = None,
        client_origin: str | None = None,
    ) -> Verdict:
        """Overeni TOTOZNOSTI - nikdy opravneni (spec §1, §5).

        `component`, `key_id` a `origin` jdou JEN do auditu - o overeni
        samotnem nerozhoduji. Odpovidaji na "kdo se ptal", zatimco `subject`
        odpovida na "koho se ptal": bez nich se z auditu neda zjistit, z jake
        adresy se nekdo uspesne overil, jen ze ktere byl odmitnut
        (`origin_denied`) - a to je pri vysetrovani presne naopak.

        Chyba z `check_purpose`/`check_identity` neni udalost uzivatele
        (je to chyba volajiciho), takze se neloguje - vyjimka utece drive,
        nez dojde na vypocet verdiktu.
        """
        purpose = check_purpose(purpose)
        name = check_identity(username)
        if client_origin is not None:
            client_origin = _check_client_origin(client_origin)
        # Klic omezovani je adresa CLOVEKA. Adresa serveru aplikace (`origin`)
        # jim neni: sdili ji vsichni jeji uzivatele.
        verdikt, lock = self._authenticate_verdict(
            name, credentials, purpose, _throttle_key(client_origin),
        )
        self._audit(
            kind="authenticate",
            subject=f"user:{name}",
            purpose=purpose,
            component=component,
            # Nepredane pole se do radku NEPISE (stejne jako `reason`):
            # lokalni volani pres `Access.local` zadnou adresu ani klic nema
            # a prazdna hodnota by predstirala, ze se meril a nic nevysel.
            **({"key_id": key_id} if key_id else {}),
            **({"origin": origin} if origin else {}),
            # Adresa CLOVEKA, jak ji hlasi aplikace. O overeni nerozhoduje
            # a origin ACL dal meri `origin`, tedy to, odkud pozadavek
            # skutecne prisel; je ale klicem omezovani pokusu.
            **({"client_origin": client_origin} if client_origin else {}),
            outcome=verdikt.outcome,
            **({"reason": verdikt.reason} if verdikt.reason else {}),
            # Timhle pokusem nastal zamek: rozsah (adresa/jmeno), kolikaty
            # v rade a na jak dlouho. Zamek na JMENO znamena hadani z mnoha
            # adres - to je radek, ktery ma spravce v auditu hledat.
            **lock,
            gen=verdikt.gen,
        )
        return verdikt

    def _authenticate_verdict(
        self, name: str, credentials, purpose: str, key: str | None = None,
    ) -> tuple[Verdict, dict]:
        """Samotny vypocet verdiktu - jediny vystupni bod dela `authenticate`,
        aby audit zalogoval kazde volani prave jednou.

        `key` je klic omezovani (adresa klienta, viz `_throttle_key`). Druha
        polozka vysledku jsou pole zamku pro audit - prazdna, kdyz timhle
        pokusem zadny nenastal.
        """
        directory = self._dir(USER_PREFIX, name)
        gen = self.generation()

        if not directory.is_dir():
            return Verdict.refused("unknown_user", gen=gen), {}
        if (directory / "disabled").exists():
            return Verdict.refused("disabled", gen=gen), {}

        secret = directory / "totp.secret"
        if not _usable_secret(secret):
            # Zalozeny adresar bez tajemstvi neni "spatny kod": je to
            # nedokoncene zavedeni a spravce to ma poznat z auditu.
            return Verdict.refused("no_secret", gen=gen), {}

        if self._enrolment_expired(directory):
            return Verdict.refused("expired", gen=gen), {}

        zbyva = self._throttled(directory, key, name_cap=True)
        if zbyva is not None:
            return Verdict.throttled(zbyva, gen=gen), {}

        # Co je potreba, rozhoduje KOMPONENTA. Nezname jmeno mechanismu se
        # chova, jako by neprislo - jinak si klient vybere ten slabsi.
        code = dict(credentials or {}).get("totp")
        if not code:
            return Verdict.need_factor(("totp",), gen=gen), {}

        # Nevalidni tvar je tentyz bad_code jako spatny kod - vcetne pocitadla
        # pokusu a auditu. Jiny reason by prozradil, jak vstup vypadal.
        step = (
            _matching_step(secret.read_text(encoding="utf-8").strip(), code)
            if _is_code(code) else None
        )
        if step is None:
            lock = self._record_failure(directory, key, name_cap=True)
            return Verdict.refused("bad_code", gen=gen), lock
        if not self._consume(name, purpose, step):
            lock = self._record_failure(directory, key, name_cap=True)
            return Verdict.refused("replay", gen=gen), lock

        user = self.user(name)
        if user is None:
            # Soubeh: mezi _consume a timhle dotazem stihl remove_user smazat
            # adresar. Spravny kod bez existujiciho uzivatele neni verdikt.
            return Verdict.refused("unknown_user", gen=gen), {}

        self._clear_throttle(directory, key)
        self._complete_pairing(directory)
        return Verdict.ok(user.subject_id, user.principals, gen=gen), {}

    def authenticate_admin(
        self, name: str, first, second, *, origin: str | None = None,
    ) -> Verdict:
        """Vstup do konzole: dva kody z po sobe jdoucich oken.

        NENI to verejny endpoint ani povrch fasad - vola to konzole uvnitr
        procesu sluzby. Druhy kod musi sedet PRESNE na krok s+1: tolerance
        hodin plati pro nalezeni s, ne pro sousednost.
        """
        name = check_identity(name)
        # U konzole je `origin` adresa cloveka (meri ji proxy pred ni), takze
        # je to zaroven klic omezovani.
        verdikt, lock = self._authenticate_admin_verdict(
            name, first, second, _throttle_key(origin),
        )
        self._audit(
            kind="authenticate",
            subject=f"admin:{name}",
            purpose="admin",
            # Komponenta tu zadna neni (je to konzole), adresa ale ano -
            # a prihlaseni spravce je nejzajimavejsi udalost v realmu, takze
            # "odkud" tu chybelo nejcitelneji.
            **({"origin": origin} if origin else {}),
            outcome=verdikt.outcome,
            **({"reason": verdikt.reason} if verdikt.reason else {}),
            **lock,
            gen=verdikt.gen,
        )
        return verdikt

    def _authenticate_admin_verdict(
        self, name: str, first, second, key: str | None = None,
    ) -> tuple[Verdict, dict]:
        """Samotny vypocet verdiktu - jediny vystupni bod dela
        `authenticate_admin`, aby audit zalogoval kazde volani prave jednou.

        Bez pomaleho pocitadla na jmeno (`name_cap=False`): dva kody po sobe
        se uhodnout nedaji a zamek na jmeno by tu slouzil jen k tomu, aby
        nekdo spravce z konzole vyradil.
        """
        directory = self._dir(ADMIN_PREFIX, name)
        gen = self.generation()

        if not directory.is_dir():
            return Verdict.refused("unknown_user", gen=gen), {}
        if (directory / "disabled").exists():
            return Verdict.refused("disabled", gen=gen), {}
        secret = directory / "totp.secret"
        if not _usable_secret(secret):
            return Verdict.refused("no_secret", gen=gen), {}
        if self._enrolment_expired(directory):
            return Verdict.refused("expired", gen=gen), {}

        zbyva = self._throttled(directory, key, name_cap=False)
        if zbyva is not None:
            return Verdict.throttled(zbyva, gen=gen), {}

        tajemstvi = secret.read_text(encoding="utf-8").strip()
        # Stejne jako u uzivatele: nevalidni tvar kterehokoli z kodu je bad_code.
        step = (
            _matching_step(tajemstvi, first)
            if _is_code(first) and _is_code(second) else None
        )
        if step is None or not _code_at_step(tajemstvi, step + 1, second):
            lock = self._record_failure(directory, key, name_cap=False)
            return Verdict.refused("bad_code", gen=gen), lock
        if not self._consume(name, "admin", step, step + 1, prefix=ADMIN_PREFIX):
            lock = self._record_failure(directory, key, name_cap=False)
            return Verdict.refused("replay", gen=gen), lock

        self._clear_throttle(directory, key)
        self._complete_pairing(directory)
        return Verdict.ok(f"admin:{name}", frozenset(), gen=gen), {}

    # == zapis: uzivatele ==================================================

    def _bump_gen(self) -> None:
        # Volat JEN pod _locked - jinak se dva zapisy sejdou na temz cisle.
        _replace(self.home / GEN, str(self.generation() + 1))

    @_zapis
    def add_user(self, name: str) -> Enrolment:
        name = check_identity(name)
        _require_pairing()
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if directory.exists():
                raise ValueError(
                    f"uzivatel {name!r} uz existuje; prepsat jeho "
                    f"tajemstvi by ho zamklo ven"
                )
            directory.mkdir(mode=DIR_MODE)
            os.chmod(directory, DIR_MODE)  # mkdir podleha umask, chmod ne
            enrolment = self._pair(name, directory, role="member")
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="add_user", name=name)
        return enrolment

    @_zapis
    def pair_missing(self) -> list[Enrolment]:
        """Doplni parovaci kod tem, kdo zadny nemaji. Ostatnich se nedotykej.

        Sluzba restartovana ve 3 rano nesmi vymenit tajemstvi lidem, kteri uz
        je maji - autentikator by dal vydaval kody, ktere uz nikam nepatri.
        """
        _require_pairing()
        with _locked(self.home):
            doplneno = []
            for directory in sorted(self.home.glob(f"{USER_PREFIX}*")):
                if not directory.is_dir() or _usable_secret(
                    directory / "totp.secret"
                ):
                    continue
                # Osireny QR nebo prazdny totp.secret z preruseneho zapisu
                # by jinak srazil _pair na FileExistsError - viz pair().
                for artefakt in CREDENTIAL_ARTEFACTS:
                    (directory / artefakt).unlink(missing_ok=True)
                name = check_identity(directory.name[len(USER_PREFIX):])
                doplneno.append(
                    self._pair(name, directory, role="member")
                )
                self._audit(
                    kind="write", actor=self.actor, op="pair_missing", name=name,
                )
            if doplneno:
                self._bump_gen()
        return doplneno

    def _pair(self, name: str, directory: Path, role: str) -> Enrolment:
        pyotp = _require_totp()

        secret = pyotp.random_base32()
        if self.realm:
            # Stitek <realm>-<role>-<jmeno>: v telefonu je videt realm i role.
            # Je to napis pro lidske oci - NIKDY se neparsuje zpet.
            label = f"{self.realm}-{role}-{name}"
            issuer = self.realm
        else:
            label = f"{ISSUER}:user:{name}"
            issuer = ISSUER
        uri = pyotp.TOTP(secret).provisioning_uri(name=label, issuer_name=issuer)
        # `totp.secret` se zapisuje az POSLEDNI: jeho pritomnost je znamkou
        # dokonceneho zavedeni. Kdyby padl zapis QR/issued uprostred, nezustane
        # ucet se zivym tajemstvim bez artefaktu k parovani.
        _write(directory / "totp.uri", uri)
        _write(directory / "totp.txt", _qr_text(uri))
        _write(directory / "totp.issued", str(int(time.time())))
        _write(directory / "totp.secret", secret)
        return Enrolment(name=name, directory=directory, label=label, role=role)

    # == zapis: skupiny ====================================================

    @_zapis
    def add_group(self, name: str) -> None:
        name = check_name(name)
        if name in AUTOMATIC_GROUPS:
            raise ValueError(
                f"skupina {name!r} je vyhrazena: clenstvi v ni je automaticke "
                f"a nejde spravovat"
            )
        if name in RETIRED_GROUPS:
            raise ValueError(
                f"jmeno {name!r} je vyslouzile: bylo automaticke a uz se "
                f"nepridava. Zalozit ho jako beznou skupinu nejde - starsi ACL "
                f"psane ve vyznamu 'kdokoli prihlaseny' by tise zacalo platit "
                f"jen pro jeji cleny"
            )
        with _locked(self.home):
            table = self._table()
            if name in table:
                raise ValueError(f"skupina {name!r} uz existuje")
            table[name] = {"members": [], "includes": []}
            self._write_table(table)
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="add_group", name=name)

    @_zapis
    def add_member(self, group: str, name: str) -> None:
        group, name = check_name(group), check_identity(name)
        with _locked(self.home):
            table = self._table()
            if group not in table:
                # Preklep by jinak zalozil skupinu, kterou nikdo nikdy nenapsal
                # do zadneho ACL - clenstvi bez ucinku, ktere vypada hotove.
                raise ValueError(f"skupina {group!r} neexistuje")
            if not self._dir(USER_PREFIX, name).is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            members = set(table[group].get("members", ()))
            members.add(name)
            table[group]["members"] = sorted(members)
            self._write_table(table)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="add_member",
                group=group, member=name,
            )

    @_zapis
    def include(self, parent: str, child: str) -> None:
        """`parent` OBSAHUJE `child`: kdo je v child, je i v parent."""
        parent, child = check_name(parent), check_name(child)
        with _locked(self.home):
            table = self._table()
            for group in (parent, child):
                if group not in table:
                    raise ValueError(f"skupina {group!r} neexistuje")
            if parent == child:
                raise ValueError(f"skupina {parent!r} nemuze obsahovat sama sebe")
            if parent in _descendants(table, child):
                # Cyklus cteni prezije, ale VYROBIT ho je vzdycky omyl - a v tuhle
                # chvili jeste vime, kdo ho dela a proc.
                raise ValueError(
                    f"{parent!r} uz je obsazena v {child!r}; opacne zretezeni by "
                    f"udelalo cyklus"
                )
            includes = set(table[parent].get("includes", ()))
            includes.add(child)
            table[parent]["includes"] = sorted(includes)
            self._write_table(table)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="include",
                parent=parent, child=child,
            )

    # == zapis: komponenty ================================================

    @_zapis
    def register_component(self, name: str, origins=(), detail=False) -> str:
        """Registrace aplikace = udeleni pristupu k verejnemu API realmu.

        Klic se VRACI JEDNOU a nikde se neuklada - jen jeho sha256 otisk.
        """
        name = _check_component_name(name)
        origins = tuple(_check_origin(origin) for origin in origins)
        with _locked(self.home):
            data = self._components_table()
            if name in data["components"]:
                raise ValueError(
                    f"komponenta {name!r} uz existuje; klic se nevzpomina, "
                    f"odvolej a registruj znovu"
                )
            key_id = f"k{data['next_key_id']}"
            data["next_key_id"] += 1
            klic = f"am_{key_id}_{secrets.token_hex(32)}"
            data["components"][name] = {
                "key_id": key_id,
                "key_hash": hashlib.sha256(klic.encode()).hexdigest(),
                "origins": sorted(origins),
                "detail": bool(detail),
            }
            _replace(self.home / COMPONENTS, json.dumps(data, indent=2, sort_keys=True))
            self._bump_gen()
            # Nikdy klic - jen jmeno a key_id, ktery ho identifikuje bez odhaleni.
            self._audit(
                kind="write", actor=self.actor, op="register_component",
                name=name, key_id=key_id,
            )
        return klic

    @_zapis
    def revoke_component(self, name: str) -> None:
        """Odvolani komponenty. Nasledne registrace ma novy klic."""
        name = _check_component_name(name)
        with _locked(self.home):
            data = self._components_table()
            if name not in data["components"]:
                raise ValueError(f"komponenta {name!r} neexistuje")
            del data["components"][name]
            _replace(self.home / COMPONENTS, json.dumps(data, indent=2, sort_keys=True))
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="revoke_component", name=name,
            )

    @_zapis
    def add_origin(self, name: str, origin: str) -> None:
        """Prida komponente povoleny rozsah, aniz by se sahlo na klic.

        Bez tohohle by zmena rozsahu znamenala odvolat a registrovat znovu -
        tedy vymenit klic ve vsech aplikacich kvuli tomu, ze se presunul
        server. Rozsah, ktery uz je pokryty, je bez ucinku (ne chyba):
        `10.0.0.5` se nepridava, kdyz uz tam `10.0.0.5/32` je.
        """
        name = _check_component_name(name)
        origin = _check_origin(origin)
        with _locked(self.home):
            data = self._components_table()
            if name not in data["components"]:
                raise ValueError(f"komponenta {name!r} neexistuje")
            zaznam = data["components"][name]
            stavajici = list(zaznam.get("origins", ()))
            if _stejna_sit(origin, stavajici) is not None:
                return
            zaznam["origins"] = sorted([*stavajici, origin])
            _replace(self.home / COMPONENTS, json.dumps(data, indent=2, sort_keys=True))
            # Generace nese cache klicu v serveru. Bez bumpu by novy rozsah
            # zacal platit az po restartu sluzby.
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="add_origin",
                name=name, range=origin,
            )

    @_zapis
    def set_detail(self, name: str, detail: bool) -> None:
        """Prepne, jestli komponenta smi videt DUVOD zamitnuti - bez vymeny
        klice.

        Tataz uvaha jako u `add_origin`: bez tohohle by zmena znamenala
        odvolat a registrovat znovu, tedy vymenit klic ve vsech instalacich
        aplikace jen proto, ze se zmenil nazor na to, kolik smi videt.

        `detail` neni oprávnění navic, je to VYPNUTI postranniho kanalu
        (spec §3.1): komu se to zapne, ten z odpovedi rozezna `unknown_user`
        od `bad_code` - a tim si umi vypsat uzivatele. Proto to smi dostat
        jen duveryhodne zapojeni.
        """
        name = _check_component_name(name)
        detail = bool(detail)
        with _locked(self.home):
            data = self._components_table()
            if name not in data["components"]:
                raise ValueError(f"komponenta {name!r} neexistuje")
            zaznam = data["components"][name]
            if bool(zaznam.get("detail", False)) == detail:
                return                    # bez zmeny se negeneruje ani audit
            zaznam["detail"] = detail
            _replace(self.home / COMPONENTS, json.dumps(data, indent=2, sort_keys=True))
            # Generace nese cache klicu v serveru - bez bumpu by zmena zacala
            # platit az po restartu (stejne jako u rozsahu).
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="set_detail",
                name=name, detail=detail,
            )

    @_zapis
    def remove_origin(self, name: str, origin: str) -> None:
        """Odebere komponente povoleny rozsah.

        Porovnava se SIT, ne retezec - kdo v konzoli vidi `10.0.0.5/32`,
        odebere ho i zapisem `10.0.0.5`. Odebrani posledniho rozsahu je
        dovolene: prazdny seznam znamena jen smycku (viz `_origin_allowed`),
        cimz se komponenta fakticky vypne, ale klic zustava.
        """
        name = _check_component_name(name)
        origin = _check_origin(origin)
        with _locked(self.home):
            data = self._components_table()
            if name not in data["components"]:
                raise ValueError(f"komponenta {name!r} neexistuje")
            zaznam = data["components"][name]
            stavajici = list(zaznam.get("origins", ()))
            sedici = _stejna_sit(origin, stavajici)
            if sedici is None:
                raise ValueError(
                    f"komponenta {name!r} rozsah {origin!r} nema"
                )
            stavajici.remove(sedici)
            zaznam["origins"] = sorted(stavajici)
            _replace(self.home / COMPONENTS, json.dumps(data, indent=2, sort_keys=True))
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="remove_origin",
                name=name, range=sedici,
            )

    # == zapis: zivotni cyklus =============================================

    @_zapis
    def disable_user(self, name: str) -> None:
        """Docasne vypnuti. Clenstvi i auditni stopa zustavaji."""
        name = check_identity(name)
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            if (directory / "disabled").exists():
                return
            _write(directory / "disabled", "")
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="disable_user", name=name)

    @_zapis
    def enable_user(self, name: str) -> None:
        name = check_identity(name)
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            if not (directory / "disabled").exists():
                return
            (directory / "disabled").unlink(missing_ok=True)
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="enable_user", name=name)

    @_zapis
    def remove_group(self, name: str) -> None:
        """Smaz skupinu VCETNE odkazu v cizim zretezeni.

        Prime clenstvi zanikaji spolu se skupinou samotnou; odkaz na ni
        v cizim `includes` by jinak zustal viset na jmeno, ktere uz nikam
        nevede - stejna uvaha jako `remove_user` scrubuje jmeno ze seznamu
        clenu.
        """
        name = check_name(name)
        if name in RESERVED_GROUPS:
            # Vyhrazena skupina nikdy neni v tabulce - bez tohohle by nize
            # padlo zavadejici "neexistuje", jako by sla proste zalozit
            # znovu.
            raise ValueError(
                f"skupina {name!r} je vyhrazena: clenstvi v ni je automaticke "
                f"a nejde spravovat"
            )
        with _locked(self.home):
            table = self._table()
            if name not in table:
                raise ValueError(f"skupina {name!r} neexistuje")
            del table[name]
            for data in table.values():
                includes = set(data.get("includes", ()))
                if name in includes:
                    data["includes"] = sorted(includes - {name})
            self._write_table(table)
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="remove_group", name=name)

    @_zapis
    def remove_member(self, group: str, name: str) -> None:
        group, name = check_name(group), check_identity(name)
        with _locked(self.home):
            table = self._table()
            if group not in table:
                raise ValueError(f"skupina {group!r} neexistuje")
            members = set(table[group].get("members", ()))
            if name not in members:
                # DELETE je idempotentni: "uz tam neni" je splneny cil.
                return
            members.discard(name)
            table[group]["members"] = sorted(members)
            self._write_table(table)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="remove_member",
                group=group, member=name,
            )

    @_zapis
    def remove_user(self, name: str) -> None:
        """Smaz cloveka VCETNE jmena v seznamech clenu.

        Principaly se pocitaji pri kazdem dotazu, takze zasah je ucinny uz
        smazanim adresare - ale jmeno visici v `groups.json` by matlo kazdy
        audit a jednou by se pod nim zalozil nekdo jiny.
        """
        name = check_identity(name)
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            table = self._table()
            for data in table.values():
                if name in data.get("members", ()):
                    data["members"] = sorted(set(data["members"]) - {name})
            self._write_table(table)
            shutil.rmtree(directory)
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="remove_user", name=name)

    @_zapis
    def revoke_credential(self, name: str, mechanism: str = "totp") -> None:
        """Odvolani povereni - reseni ztraceneho telefonu.

        Maze celou sadu CREDENTIAL_ARTEFACTS: totp.secret, totp.uri, totp.txt,
        totp.issued, totp.paired i used.json. Cisla spotrebovanych kroku patri
        ke staremu tajemstvi a s novym by tyz krok byl falesny replay.
        """
        if mechanism != "totp":
            raise ValueError(
                f"neznamy mechanismus {mechanism!r}; zatim existuje jen 'totp'"
            )
        name = check_identity(name)
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            if not any((directory / a).exists() for a in CREDENTIAL_ARTEFACTS):
                # Idempotentni: zadne tajemstvi neni zadny problem
                return
            for artefakt in CREDENTIAL_ARTEFACTS:
                (directory / artefakt).unlink(missing_ok=True)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="revoke_credential",
                name=name, mechanism=mechanism,
            )

    @_zapis
    def pair(self, name: str) -> Enrolment:
        """Nove parovani JEDNOHO cloveka. Existujici tajemstvi neprepise."""
        name = check_identity(name)
        _require_pairing()
        with _locked(self.home):
            directory = self._dir(USER_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"uzivatel {name!r} neexistuje")
            if _usable_secret(directory / "totp.secret"):
                raise ValueError(
                    f"uzivatel {name!r} uz tajemstvi ma; nejdriv revoke_credential - "
                    f"prepsani by ho zamklo ven"
                )
            # Osireny stav z preruseneho revoke nebo prazdny totp.secret po
            # prerusenem zapisu: uklidit artefakty pred novym _pair.
            for artefakt in CREDENTIAL_ARTEFACTS:
                (directory / artefakt).unlink(missing_ok=True)
            enrolment = self._pair(name, directory, role="member")
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="pair", name=name)
        return enrolment

    # == zapis: spravci ====================================================

    @_zapis
    def add_admin(self, name: str) -> Enrolment:
        name = check_identity(name)
        _require_pairing()
        with _locked(self.home):
            directory = self._dir(ADMIN_PREFIX, name)
            if directory.exists():
                raise ValueError(
                    f"spravce {name!r} uz existuje; prepsat jeho "
                    f"tajemstvi by ho zamklo ven"
                )
            directory.mkdir(mode=DIR_MODE)
            os.chmod(directory, DIR_MODE)  # mkdir podleha umask, chmod ne
            enrolment = self._pair(name, directory, role="admin")
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="add_admin", name=name)
        return enrolment

    def admins(self) -> list[str]:
        return sorted(
            d.name[len(ADMIN_PREFIX):]
            for d in self.home.glob(f"{ADMIN_PREFIX}*")
            if d.is_dir()
        )

    def _require_not_last_admin(self, name: str) -> None:
        # Realm nesmi zustat bez spravy; zasah ma jen provozovatel na serveru.
        # Pocitaji se jak vsichni spravci, tak spravci s pouzitelnym tajemstvim
        # (aby jediny funkcni spravce neodstranil sam sebe jen proto, ze vedle
        # nej lezi druhy ucet s odvolanym tokenem).
        all_admins = self.admins()
        usable_admins = [
            admin_name
            for admin_name in all_admins
            if _usable_secret(self._dir(ADMIN_PREFIX, admin_name) / "totp.secret")
            and not (self._dir(ADMIN_PREFIX, admin_name) / "disabled").exists()
        ]
        if all_admins == [name] or usable_admins == [name]:
            raise ValueError(
                f"{name!r} je posledni spravce realmu; odebrat ho ani mu "
                f"odvolat token nejde"
            )

    @_zapis
    def remove_admin(self, name: str) -> None:
        """Smaz spravce. Spravci nejsou v skupinach, takze zadny scrub."""
        name = check_identity(name)
        with _locked(self.home):
            self._require_not_last_admin(name)
            directory = self._dir(ADMIN_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"spravce {name!r} neexistuje")
            shutil.rmtree(directory)
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="remove_admin", name=name)

    @_zapis
    def revoke_admin_credential(self, name: str, mechanism: str = "totp") -> None:
        """Odvolani povereni spravce - reseni ztraceneho telefonu."""
        if mechanism != "totp":
            raise ValueError(
                f"neznamy mechanismus {mechanism!r}; zatim existuje jen 'totp'"
            )
        name = check_identity(name)
        with _locked(self.home):
            self._require_not_last_admin(name)
            directory = self._dir(ADMIN_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"spravce {name!r} neexistuje")
            if not any((directory / a).exists() for a in CREDENTIAL_ARTEFACTS):
                # Idempotentni: zadne tajemstvi neni zadny problem
                return
            for artefakt in CREDENTIAL_ARTEFACTS:
                (directory / artefakt).unlink(missing_ok=True)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="revoke_admin_credential",
                name=name, mechanism=mechanism,
            )

    def _replace_expired_admin_enrolment(self, name: str) -> None:
        """Vymena expirovaneho nesparovaneho tajemstvi spravce bez guardu.

        Pouziva se pri sjednoceni z deklarace: tajemstvi nikdo nikdy nepouzil,
        vymena ho nikoho nezamyka a bez vymeny by se realm zasekl. Guard
        posledniho spravce se na tuto cestu nesmi vztahovat.
        """
        name = check_identity(name)
        with _locked(self.home):
            directory = self._dir(ADMIN_PREFIX, name)
            if not any((directory / a).exists() for a in CREDENTIAL_ARTEFACTS):
                # Idempotentni: zadne tajemstvi neni zadny problem
                return
            for artefakt in CREDENTIAL_ARTEFACTS:
                (directory / artefakt).unlink(missing_ok=True)
            self._bump_gen()
            self._audit(
                kind="write", actor=self.actor, op="reconcile_reissue",
                name=name,
            )

    @_zapis
    def pair_admin(self, name: str) -> Enrolment:
        """Nove parovani spravce. Existujici tajemstvi neprepise."""
        name = check_identity(name)
        _require_pairing()
        with _locked(self.home):
            directory = self._dir(ADMIN_PREFIX, name)
            if not directory.is_dir():
                raise ValueError(f"spravce {name!r} neexistuje")
            if _usable_secret(directory / "totp.secret"):
                raise ValueError(
                    f"spravce {name!r} uz tajemstvi ma; nejdriv "
                    f"revoke_admin_credential - prepsani by ho zamklo ven"
                )
            # Osireny stav z preruseneho revoke nebo prazdny totp.secret po
            # prerusenem zapisu: uklidit artefakty pred novym _pair.
            for artefakt in CREDENTIAL_ARTEFACTS:
                (directory / artefakt).unlink(missing_ok=True)
            enrolment = self._pair(name, directory, role="admin")
            self._bump_gen()
            self._audit(kind="write", actor=self.actor, op="pair_admin", name=name)
        return enrolment

    # == anti-replay =======================================================

    def _consume(
        self, name: str, purpose: str, *steps: int, prefix: str = USER_PREFIX
    ) -> bool:
        """Zapis pouzite kroky pod jeden ucel, atomicky pod jednim zamkem.

        Na disku lezi CISLA KROKU, ne kody: zadne poverení se tim nikam
        neuklada a prorezavani je pouhe porovnani. Sestimistna hodnota se
        casem vrati, takze bez prorezavani by seznam nejen rostl, ale po case
        zacal odmitat legitimni kody.

        Kdyz je kroku vic (dvoukodove overeni spravce), plati vsechno-nebo-nic:
        prorezava se podle nejvyssiho z nich a pokud uz je zapsany KTERYKOLI
        z nich, nezapise se zadny - jinak by pulka dvojice presla jako pouzita
        a druhy pokus se stejnym prvnim kodem uz by neprosel.
        """
        path = self._dir(prefix, name) / "used.json"
        with _locked(self.home):
            if path.is_file():
                used = json.loads(path.read_text(encoding="utf-8"))
            else:
                used = {}

            nejstarsi = max(steps) - (2 * WINDOW + 1)
            used = {
                klic: [s for s in ponechane if s > nejstarsi]
                for klic, ponechane in used.items()
            }

            jiz_pouzite = used.get(purpose, ())
            if any(step in jiz_pouzite for step in steps):
                return False

            used.setdefault(purpose, []).extend(steps)
            used = {klic: ponechane for klic, ponechane in used.items() if ponechane}
            _replace(path, json.dumps(used))
            return True

    # == zretezeni =========================================================

    def _table(self) -> dict:
        path = self.home / GROUPS
        if not path.is_file():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _write_table(self, table: dict) -> None:
        self.home.mkdir(parents=True, mode=DIR_MODE, exist_ok=True)
        _replace(self.home / GROUPS, json.dumps(table, indent=2, sort_keys=True))

    def _components_table(self) -> dict:
        """Tabulka komponent: next_key_id a components."""
        path = self.home / COMPONENTS
        if not path.is_file():
            return {"next_key_id": 1, "components": {}}
        return json.loads(path.read_text(encoding="utf-8"))

    def _groups_of(self, name: str) -> set[str]:
        """Tranzitivni uzaver smerem NAHORU: kdo je v mzdach, je i v ucetni.

        Fronta s mnozinou uz nalezenych, takze cyklus ve zretezeni skonci -
        dva spravci, kazdy prida jedno zretezeni, a nikdo nevidi cely graf.
        Vyrobit cyklus sice `include` odmita, ale soubor muze prijit i odjinud.
        """
        table = self._table()

        parents: dict[str, set[str]] = {}
        for group, data in table.items():
            for child in data.get("includes", ()):
                parents.setdefault(child, set()).add(group)

        found = {g for g, data in table.items() if name in data.get("members", ())}
        queue = list(found)
        while queue:
            group = queue.pop()
            for parent in parents.get(group, ()):
                if parent not in found:
                    found.add(parent)
                    queue.append(parent)
        return found


# ===========================================================================
# Pomocne
# ===========================================================================


def _require_totp():
    """Vrat pyotp, nebo rekni JAK ho doinstalovat - ne jen ze chybi."""
    try:
        import pyotp
    except ImportError as chybi:
        raise RuntimeError(
            "TOTP potrebuje pyotp: pip install 'access-manager[totp]'"
        ) from chybi
    return pyotp


def _require_pairing() -> None:
    """Parovani chce pyotp i qrcode. Selhat ma DRIV, nez po nem neco zbyde."""
    try:
        import pyotp  # noqa: F401
        import qrcode  # noqa: F401
    except ImportError as chybi:
        raise RuntimeError(
            "zavadeni potrebuje pyotp a qrcode: pip install 'access-manager[totp]'"
        ) from chybi


def _ensure_root(home: Path) -> None:
    """Zalozi rodice domova (instance home, rodic `realm-*`), pokud chybi.

    `Path.mkdir(parents=True, mode=...)` dava chybejicim RODICUM vychozi
    prava podle umask, ne pozadovany `mode` - jen listu to respektuje. Bez
    tehle opravy je instance home (a tim i jmena realmu v nem) citelny
    komukoli. Chmod delame JEN kdyz adresar zalozime MY - cizi adresar
    (napr. uzivateluv vlastni domovsky adresar) nechavame byt.
    """
    rodic = home.parent
    if not rodic.exists():
        # exist_ok kvuli soubehu: dva prvni zapisy tehoz cerstveho domova
        # se nesmi srazit na FileExistsError.
        rodic.mkdir(parents=True, exist_ok=True)
        os.chmod(rodic, DIR_MODE)


@contextmanager
def _locked(home: Path):
    """Vyhradni zamek nad celym ulozistem.

    Kazde cteni-uprava-zapis (`used.json`, `groups.json`, `gen`) musi bezet
    pod nim: dva procesy nad tymz adresarem si jinak ztrati zapis toho
    pomalejsiho - a u anti-replay by tyz kod prosel dvakrat.

    NENI reentrantni: nic, co bezi pod zamkem, nesmi zamykat znovu.
    Zavrenim deskriptoru se zamek pousti.
    """
    _ensure_root(home)
    home.mkdir(parents=True, mode=DIR_MODE, exist_ok=True)
    os.chmod(home, DIR_MODE)
    handle = os.open(home / LOCK, os.O_WRONLY | os.O_CREAT, FILE_MODE)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        os.close(handle)


def _descendants(table: dict, start: str) -> set[str]:
    """Vsechno, co `start` obsahuje - primo i pres dalsi zretezeni."""
    seen: set[str] = set()
    queue = list(table.get(start, {}).get("includes", ()))
    while queue:
        group = queue.pop()
        if group in seen:
            continue
        seen.add(group)
        queue.extend(table.get(group, {}).get("includes", ()))
    return seen


def _write(path: Path, text: str) -> None:
    """Atomicky zapis noveho souboru s pravy 0600 (selze kdyz uz existuje).

    Pise se do docasneho souboru s 0600 a na cil se pripoji `os.link`: cilovy
    soubor se tak na disku NIKDY neobjevi prazdny nebo napul zapsany, a stejne
    jako `O_EXCL` selze na `FileExistsError`, pokud cil mezitim vznikl.
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    handle = os.open(tmp, flags, FILE_MODE)
    try:
        os.fchmod(handle, FILE_MODE)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            handle = -1
            out.write(text if text.endswith("\n") else text + "\n")
        os.link(tmp, path)
    finally:
        if handle != -1:
            os.close(handle)
        tmp.unlink(missing_ok=True)


def _replace(path: Path, text: str) -> None:
    """Prepis souboru atomicky.

    Pres unikatni docasny soubor a prejmenovani: prerusenym zapisem do
    `groups.json` by se ztratilo clenstvi vsech, a poznalo by se to az tim,
    ze nikdo nikam nesmi.
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    handle = os.open(tmp, flags, FILE_MODE)
    try:
        os.fchmod(handle, FILE_MODE)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            handle = -1
            out.write(text if text.endswith("\n") else text + "\n")
        os.replace(tmp, path)
    finally:
        if handle != -1:
            os.close(handle)
        tmp.unlink(missing_ok=True)


def _qr_text(uri: str) -> str:
    """QR jako text.

    Na server se clovek dostane pres ssh; `cat totp.txt` vypise kod do
    terminalu a telefon ho sejme z obrazovky. Obrazek je na hlave bez
    obrazovky k nicemu.
    """
    import io

    try:
        import qrcode
    except ImportError as chybi:
        raise RuntimeError(
            "textovy QR potrebuje qrcode: pip install 'access-manager[totp]'"
        ) from chybi

    code = qrcode.QRCode(border=2)
    code.add_data(uri)
    code.make(fit=True)
    buffer = io.StringIO()
    code.print_ascii(out=buffer)
    return buffer.getvalue()


#: Kolik adres si omezovani u jedne identity pamatuje.
MAX_THROTTLE_ADDRESSES = 64


def _now() -> int:
    """Cas pro omezovani pokusu. Vlastni funkce, at ho testy umi posunout."""
    return int(time.time())


def _throttle_key(address) -> str | None:
    """Klic omezovani z adresy klienta - nebo None, kdyz adresa neni.

    IPv4 cela adresa. U IPv6 jen sit /64: jeden pocitac v ni ma 2^64 adres
    a kazda by jinak mela vlastni pocitadlo. Adresa IPv4 zabalena v IPv6
    (`::ffff:a.b.c.d`) je tataz adresa IPv4. Cokoli, co adresa neni, klic
    nedava a plati pevne okno na jmeno.
    """
    if not address:
        return None
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return None
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def _lock_seconds(window_s: int, level: int, cap_s: int) -> int:
    """Delka zamku: okno, s kazdou dalsi serii dvojnasobek, nejvys `cap_s`."""
    return min(window_s * 2 ** min(level - 1, 30), cap_s)


def _empty_throttle() -> dict:
    return {
        "addresses": {},
        "name": {"failures": 0, "level": 0, "until": 0, "since": 0},
        "plain": {"since": 0, "failures": 0},
    }


def _read_throttle(path: Path) -> dict:
    """Stav omezovani jedne identity; necitelny soubor je prazdny stav.

    Poskozeny soubor NEBLOKUJE - radeji o pocitadlo prijit nez nekoho zamknout
    navzdy. Stejne dopadne soubor ve starsim tvaru (`od`, `pokusu`): prvni
    neuspech ho prepise.
    """
    state = _empty_throttle()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for key, entry in data["addresses"].items():
            state["addresses"][str(key)] = {
                field: int(entry[field])
                for field in ("failures", "level", "until", "last")
            }
        for part in ("name", "plain"):
            for field in state[part]:
                state[part][field] = int(data[part][field])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return _empty_throttle()
    return state


#: Nejkratsi tajemstvi, se kterym se smi overovat (znaku base32, tj. 80 bitu).
#: Sluzba sama vydava 32 znaku; mez je tu kvuli poskozenemu souboru.
MIN_SECRET_LENGTH = 16


def _usable_secret(path: Path) -> bool:
    """Je v souboru tajemstvi, se kterym se da overovat?

    Jen `is_file()` nestacilo. Zapis soubor nejdriv zalozi a teprve pak plni,
    takze plny disk nebo pad mezi tim necha `totp.secret` prazdny - a kod pro
    PRAZDNE tajemstvi si spocita kdokoli. Prazdny nebo useknuty soubor se
    proto bere stejne jako chybejici: nedokoncene zavedeni, ne ucet, do
    ktereho se da vejit.
    """
    try:
        text = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return False
    return len(text) >= MIN_SECRET_LENGTH


def _is_code(code) -> bool:
    """Ma vstup od klienta vubec tvar TOTP kodu - jen ASCII cislice?

    `hmac.compare_digest` na str s ne-ASCII znakem nevrati False, ale hodi
    TypeError. Ceske rozlozeni klavesnice bez Shiftu posle misto "123456"
    "ěščřžý" - a vyjimka pak utekla driv, nez se pokus zapocital do
    omezovani a zapsal do auditu (sluzba vracela 500). `isdigit` samo
    nestaci: projde mu i "²" nebo arabsko-indicke cislice.
    """
    text = str(code)
    return text.isascii() and text.isdigit()


def _matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Ktery casovy krok ten kod odpovida - nebo `None`.

    `pyotp.verify` odpovi jen ano/ne, jenze pro anti-replay potrebujeme VEDET
    KTERY krok se spotreboval; bez toho by "pouzity kod" nesel zapamatovat.
    """
    if not _is_code(code):
        return None
    pyotp = _require_totp()

    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    for offset in range(-WINDOW, WINDOW + 1):
        moment = now + offset * totp.interval
        if hmac.compare_digest(totp.at(moment), str(code)):
            return int(moment // totp.interval)
    return None


def _code_at_step(secret: str, step: int, code) -> bool:
    """Sedi kod PRESNE na dany krok? Zadna tolerance - sousednost je tvrda."""
    if not _is_code(code):
        return False
    pyotp = _require_totp()
    totp = pyotp.TOTP(secret)
    return hmac.compare_digest(totp.at(step * totp.interval), str(code))


def _check_client_origin(client_origin) -> str:
    """Adresa klienta od aplikace: jedna IP adresa, nic jineho.

    Do auditu jde retezec od volajiciho, takze se overuje tvar - jinak by si
    aplikace do stopy zapsala cokoli. Rozsah (CIDR) tu smysl nema.
    """
    if not isinstance(client_origin, str):
        raise ValueError("client_origin musi byt IP adresa")
    try:
        return str(ipaddress.ip_address(client_origin.strip()))
    except ValueError:
        zkracene = client_origin[:60]
        raise ValueError(f"client_origin {zkracene!r} neni IP adresa") from None


def _check_origin(origin: str) -> str:
    """Povoleny rozsah: IP adresa nebo CIDR, IPv4 i IPv6.

    Preklep by jinak zapadl tise - origin se uklada verbatim a `_origin_allowed`
    nerozpoznanou polozku PRESKAKUJE, takze by komponenta prestala pouštět
    a nikde by nebylo videt proc.
    """
    text = str(origin).strip()
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError as chyba:
        raise ValueError(
            f"neplatny origin {origin!r}: neni to platna IP adresa ani CIDR"
        ) from chyba
    return text


def _stejna_sit(origin: str, mezi):
    """Vrati polozku z `mezi`, ktera znaci tutez sit jako `origin`, jinak None.

    Porovnavat retezce nestaci: `10.0.0.5` a `10.0.0.5/32` je totez a ulozit
    oboji by znamenalo dva zaznamy, ze kterych jde odebrat jen jeden.
    """
    try:
        hledana = ipaddress.ip_network(origin, strict=False)
    except ValueError:
        return None
    for polozka in mezi:
        try:
            if ipaddress.ip_network(polozka, strict=False) == hledana:
                return polozka
        except ValueError:
            continue
    return None


def _check_component_name(name: str) -> str:
    """Jmeno komponenty: nepruhledne, bez lomitka, bileho mista a ridicich znaku.

    Neni to cesta - s lomitkem by komponenta nesla v konzoli odvolat pres
    `/applications/<name>/revoke`. Plati stejny strop delky jako u identit.
    """
    text = str(name).strip()
    if not text:
        raise ValueError("jmeno komponenty nesmi byt prazdne")
    if len(text) > MAX_NAME_LENGTH:
        raise ValueError(
            f"neplatne jmeno komponenty: delka presahuje {MAX_NAME_LENGTH} znaku"
        )
    if text in {".", ".."}:
        raise ValueError(f"neplatne jmeno komponenty {name!r}")
    for c in text:
        if c.isspace() or ord(c) < 32 or ord(c) == 127 or c in {"/", "\\"}:
            raise ValueError(
                f"neplatne jmeno komponenty {name!r}: nesmi obsahovat lomitka, "
                f"bile znaky nebo ridici znaky"
            )
    return text
