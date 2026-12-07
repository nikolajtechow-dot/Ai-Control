# -*- coding: utf-8 -*-
"""
portal_core.py – kerne for Ai Control Kundeportal (multi-tenant)
================================================================
Indeholder al data- og licenslogik, uafhængigt af web-laget, så den kan
testes for sig:

  • Produkt-/modulkatalog og priser
  • Tenant-lager: én mappe pr. kunde med alle oplysninger
  • Brugeroprettelse + kodeord (PBKDF2-hash, aldrig i klartekst)
  • Licensudstedelse med PRÆCIS samme RSA-signering som sælger-værktøjet
    (noeglegenerator), så portalens nøgler verificerer i de udsendte programmer
  • Abonnementsstyring (aktiv/udløbet, forny, opgradér)

SIKKERHED: den PRIVATE RSA-nøgle må ALDRIG ligge i web-roden eller i git.
Den hentes i denne rækkefølge:
  1) miljøvariabler  AICTRL_PRIV_N / AICTRL_PRIV_D   (anbefales i produktion)
  2) filen          secrets/noegle_privat.py          (kun lokal udvikling)
Findes ingen af delene, kører portalen i "kan ikke signere"-tilstand: kunder
kan oprettes og se status, men nøgler udstedes ikke, før nøglen er sat op.
"""

import os
import re
import json
import time
import hmac
import base64
import hashlib
import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TENANTS_DIR = os.path.join(BASE_DIR, "tenants")
PAKKER_DIR = os.path.join(BASE_DIR, "pakker")      # release-zip + datablade til download

# ---------------------------------------------------------------------------
# Offentlig nøgle (til portalens egen selv-verifikation – samme som i licens.py)
# ---------------------------------------------------------------------------
PUB_N = 26728511453390142677703689618294688609630909246456093761897633940755669370588801928186190844667737336839006754850133704054557966118407496921053432724178327337880543296617830525833381619073958368679230152519307537170801442609107287849960041230417758913026955540070576842264460869112854210708578325814938760169805712052573209103483497942338678189907874349228324140417692473781387252431123838332123121067409325480919068856793726708737957682020140963159292091480422892089221196778091122369679397627682455441131214655060416359840772816740305385717613303206545828318768957152531420766336046292383287074264823511747628853933
PUB_E = 65537


def _load_priv():
    """Hent den private nøgle fra miljø eller lokal fil – aldrig fra web-roden."""
    n = os.environ.get("AICTRL_PRIV_N")
    d = os.environ.get("AICTRL_PRIV_D")
    if n and d:
        try:
            return int(n), int(d)
        except ValueError:
            pass
    try:
        import importlib.util
        sti = os.path.join(BASE_DIR, "secrets", "noegle_privat.py")
        spec = importlib.util.spec_from_file_location("noegle_privat", sti)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return int(mod.PRIV_N), int(mod.PRIV_D)
    except Exception:
        return None, None


PRIV_N, PRIV_D = _load_priv()


def kan_signere():
    return PRIV_N is not None and PRIV_D is not None


# ---------------------------------------------------------------------------
# Licens-signering – IDENTISK ordning som noeglegenerator.py
# ---------------------------------------------------------------------------
def _digest(modul_id, kunde):
    msg = (modul_id.strip().lower() + "|" + kunde.strip()).encode("utf-8")
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def lav_noegle(modul_id, kunde):
    """Signér (modul|kunde) med den private nøgle. Returnér base64url-streng."""
    if not kan_signere():
        raise RuntimeError("Privat nøgle ikke konfigureret – kan ikke udstede licensnøgler")
    sig = pow(_digest(modul_id, kunde), PRIV_D, PRIV_N)
    return base64.urlsafe_b64encode(sig.to_bytes(256, "big")).decode("ascii")


def verificer_noegle(modul_id, kunde, noegle):
    """Samme verifikation som i de udsendte programmer (kun offentlig nøgle)."""
    try:
        raw = base64.urlsafe_b64decode(noegle.strip().encode("ascii"))
        return pow(int.from_bytes(raw, "big"), PUB_E, PUB_N) == _digest(modul_id, kunde)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Produkt- og modulkatalog  (priser er pladsholdere – ret frit)
# ---------------------------------------------------------------------------
PRODUKTER = {
    "controller": dict(
        navn="Ai HVAC Controller", type="program", licens=False,
        pris_md=0, pris_engang=11900,
        kort="Den centrale aggregatstyring (CTS). Købes som program – kører på "
             "Raspberry Pi eller PC. Grundlaget alle moduler kobles på.",
        pakke="Ai HVAC Controller.zip", datablad="Ai HVAC Controller - Datablad.pdf"),
    "cts": dict(
        navn="Ai CTS Modul", type="modul", licens=True, modul_id="cts",
        pris_md=499, pris_engang=0,
        kort="Rum- og VAV-styring (DCV) pr. etage/rum, med valgfri køle-/varmeflade "
             "pr. rum. Abonnement.",
        pakke="Ai CTS Modul.zip", datablad="Ai Control - CTS Modul - Datablad.pdf"),
    "optimizer": dict(
        navn="Ai Teknisk Assistent", type="modul", licens=True, modul_id="optimizer",
        pris_md=299, pris_engang=0,
        kort="Driftanalyse og konkrete forbedrings-/energiforslag ud fra anlæggets "
             "egne data. Read-only. Abonnement.",
        pakke="Ai Teknisk Assistent.zip", datablad="Ai Control - Teknisk Assistent - Datablad.pdf"),
}

# Abonnementsperioder (måneder) kunden kan vælge ved køb/fornyelse
PERIODER = {"1 måned": 1, "3 måneder": 3, "12 måneder": 12}


# ---------------------------------------------------------------------------
# Kodeord (PBKDF2 – aldrig klartekst)
# ---------------------------------------------------------------------------
def hash_pw(password, salt=None, iters=200_000):
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return "$".join(["pbkdf2", str(iters), salt.hex(), dk.hex()])


def verify_pw(password, stored):
    try:
        _algo, iters, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Tenant-lager – én mappe pr. kunde
# ---------------------------------------------------------------------------
def _slug(navn):
    s = re.sub(r"[^a-z0-9]+", "-", navn.lower().strip()).strip("-")
    return s or "kunde"


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _today():
    return datetime.date.today()


class TenantStore:
    """Fil-baseret multi-tenant-lager. Hver tenant = en mappe under tenants/
    med tenant.json (oplysninger + login + abonnement), licenser.json og de
    færdige licens-<modul>.key-filer, kunden kan downloade."""

    def __init__(self, root=TENANTS_DIR):
        self.root = root
        os.makedirs(self.root, exist_ok=True)

    # ---- stier ----
    def dir(self, tid):
        return os.path.join(self.root, tid)

    def _path(self, tid, navn):
        return os.path.join(self.dir(tid), navn)

    # ---- opret / hent / gem ----
    def opret_tenant(self, firma, kontakt, email, password, telefon=""):
        email = email.strip().lower()
        if self.find_email(email):
            return None, "Der findes allerede en konto med den e-mail."
        base = _slug(firma)
        tid = base
        i = 2
        while os.path.exists(self.dir(tid)):
            tid = f"{base}-{i}"; i += 1
        os.makedirs(self.dir(tid), exist_ok=True)
        tenant = dict(
            id=tid, firma=firma.strip(), kontakt=kontakt.strip(), email=email,
            telefon=telefon.strip(), rolle="kunde", pw=hash_pw(password),
            oprettet=_now(), controller=False, abonnementer={}, noter="")
        self.gem(tenant)
        self._skriv_licenser(tid, [])
        self._skriv_info(tenant)
        return tenant, None

    def gem(self, tenant):
        with open(self._path(tenant["id"], "tenant.json"), "w", encoding="utf-8") as f:
            json.dump(tenant, f, indent=2, ensure_ascii=False)

    def hent(self, tid):
        try:
            with open(self._path(tid, "tenant.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def find_email(self, email):
        email = email.strip().lower()
        for t in self.alle():
            if t.get("email", "").lower() == email:
                return t
        return None

    def alle(self):
        out = []
        if not os.path.isdir(self.root):
            return out
        for tid in sorted(os.listdir(self.root)):
            t = self.hent(tid)
            if t:
                out.append(t)
        return out

    # ---- licenser ----
    def _skriv_licenser(self, tid, lst):
        with open(self._path(tid, "licenser.json"), "w", encoding="utf-8") as f:
            json.dump(lst, f, indent=2, ensure_ascii=False)

    def licenser(self, tid):
        try:
            with open(self._path(tid, "licenser.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def udsted_licens(self, tenant, produkt_id, maaneder):
        """Køb/forny et modul: signér nøgle, skriv licens.key-fil, opdatér abonnement.
        Returnerer (licens-dict, fejl)."""
        p = PRODUKTER.get(produkt_id)
        if not p:
            return None, "Ukendt produkt."
        tid = tenant["id"]
        # Programmet (controller) kræver ingen nøgle – markér blot som ejet
        if not p["licens"]:
            tenant["controller"] = True
            self.gem(tenant); self._skriv_info(tenant)
            return dict(produkt=produkt_id, type="program"), None
        if not kan_signere():
            return None, ("Serveren mangler den private signeringsnøgle. "
                          "Konfigurér AICTRL_PRIV_N/AICTRL_PRIV_D eller secrets/noegle_privat.py.")
        modul_id = p["modul_id"]
        kunde = tenant["firma"]
        noegle = lav_noegle(modul_id, kunde)
        start = _today()
        slut = _add_months(start, int(maaneder))
        # licens.key-fil i PRÆCIS det format de udsendte programmer læser
        keytekst = f"kunde = {kunde}\nmodul = {modul_id}\nnoegle = {noegle}\n"
        with open(self._path(tid, f"licens-{modul_id}.key"), "w", encoding="utf-8") as f:
            f.write(keytekst)
        # opdatér/forny abonnement
        abos = tenant.setdefault("abonnementer", {})
        eksist = abos.get(produkt_id)
        if eksist and eksist.get("slut"):
            # forny fra den seneste af i dag / nuværende slutdato
            try:
                cur = datetime.date.fromisoformat(eksist["slut"])
                start = max(start, cur)
                slut = _add_months(start, int(maaneder))
            except ValueError:
                pass
        abos[produkt_id] = dict(modul_id=modul_id, status="aktiv",
                                start=str(_today()), slut=str(slut),
                                maaneder=int(maaneder), pris_md=p["pris_md"],
                                udstedt=_now())
        self.gem(tenant)
        # licenshistorik
        lst = self.licenser(tid)
        lst.append(dict(produkt=produkt_id, modul_id=modul_id, kunde=kunde,
                        noegle=noegle, udstedt=_now(), udloeber=str(slut),
                        status="aktiv"))
        self._skriv_licenser(tid, lst)
        self._skriv_info(tenant)
        return dict(produkt=produkt_id, modul_id=modul_id, noegle=noegle,
                    keyfil=f"licens-{modul_id}.key", slut=str(slut)), None

    def tilbagekald(self, tenant, produkt_id):
        """Admin: markér abonnement som tilbagekaldt og fjern key-filen.
        Bemærk: en allerede downloadet nøgle kan ikke fjernes eksternt med den
        nuværende nøgleordning (kræver udløb i nøgleformatet – se LÆS MIG)."""
        tid = tenant["id"]
        abos = tenant.get("abonnementer", {})
        if produkt_id in abos:
            abos[produkt_id]["status"] = "tilbagekaldt"
        p = PRODUKTER.get(produkt_id, {})
        mid = p.get("modul_id")
        if mid:
            try:
                os.remove(self._path(tid, f"licens-{mid}.key"))
            except OSError:
                pass
        self.gem(tenant)
        lst = self.licenser(tid)
        for l in lst:
            if l.get("produkt") == produkt_id and l.get("status") == "aktiv":
                l["status"] = "tilbagekaldt"
        self._skriv_licenser(tid, lst)
        self._skriv_info(tenant)
        return True

    def status_abonnement(self, tenant):
        """Beregn aktuel status (aktiv/udløbet/dage tilbage) pr. abonnement."""
        ud = {}
        for pid, a in tenant.get("abonnementer", {}).items():
            try:
                slut = datetime.date.fromisoformat(a["slut"])
                dage = (slut - _today()).days
            except (ValueError, KeyError):
                dage = None
            aktiv = a.get("status") == "aktiv" and (dage is None or dage >= 0)
            ud[pid] = dict(a, aktiv=aktiv, dage_tilbage=dage,
                           udloebet=(dage is not None and dage < 0))
        return ud

    def _skriv_info(self, tenant):
        """Menneskelæsbar oversigt i tenant-mappen (alle relevante oplysninger)."""
        tid = tenant["id"]
        linjer = [
            "Ai Control – kundeoplysninger",
            "=============================",
            f"Tenant-id:   {tenant['id']}",
            f"Firma:       {tenant['firma']}",
            f"Kontakt:     {tenant.get('kontakt','')}",
            f"E-mail:      {tenant.get('email','')}",
            f"Telefon:     {tenant.get('telefon','')}",
            f"Oprettet:    {tenant.get('oprettet','')}",
            f"Program:     {'Ai HVAC Controller (ejet)' if tenant.get('controller') else 'ikke anskaffet'}",
            "",
            "Abonnementer / moduler:",
        ]
        st = self.status_abonnement(tenant)
        if st:
            for pid, a in st.items():
                navn = PRODUKTER.get(pid, {}).get("navn", pid)
                linjer.append(f"  • {navn}: {a.get('status')} "
                              f"(til {a.get('slut','?')}, "
                              f"{a.get('dage_tilbage','?')} dage tilbage)")
        else:
            linjer.append("  (ingen)")
        linjer += ["", f"Senest opdateret: {_now()}"]
        try:
            with open(self._path(tid, "oplysninger.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(linjer))
        except OSError:
            pass


def _add_months(d, months):
    m = d.month - 1 + months
    y = d.year + m // 12
    m = m % 12 + 1
    import calendar
    day = min(d.day, calendar.monthrange(y, m)[1])
    return datetime.date(y, m, day)
