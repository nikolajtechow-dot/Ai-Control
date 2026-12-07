# -*- coding: utf-8 -*-
"""
webapp.py – Ai Control Kundeportal (multi-tenant, selvbetjening)
================================================================
Afhængighedsfri web-portal bygget på Pythons standardbibliotek – kræver INGEN
pip-installation. Start med:

    python3 webapp.py            (åbn http://localhost:8000)

Funktioner:
  • Landingsside med produkter/moduler og priser
  • Onboarding: kunder opretter selv konto (= egen tenant/mappe)
  • Login/session (signeret cookie), kodeord som PBKDF2-hash
  • Dashboard: licenser, abonnementsstatus, downloads (program, licens.key, datablad)
  • Selvbetjening: køb/forny/opgradér moduler → serveren signerer licensnøgle automatisk
  • Admin: overblik over alle tenants, udsted/tilbagekald licenser

Se LÆS MIG.txt for sikkerhed (privat nøgle, HTTPS) og drift.
"""

import os
import io
import json
import html
import time
import hmac
import base64
import hashlib
import zipfile
import mimetypes
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import portal_core as PC

BASE_DIR = PC.BASE_DIR
REPO_DIR = os.path.dirname(BASE_DIR)          # "Ai-Control Masteren" – kildemapper til datablade/pakker
STORE = PC.TenantStore()

# datablade ligger i produktmapperne i repoet
DATABLAD_STI = {
    "controller": os.path.join(REPO_DIR, "datablade og dokumentation", "Ai HVAC Controller - Datablad.pdf"),
    "cts": os.path.join(REPO_DIR, "Ai CTS Modul", "Ai Control - CTS Modul - Datablad.pdf"),
    "optimizer": os.path.join(REPO_DIR, "Ai Teknisk Optimizer", "Ai Control - Teknisk Assistent - Datablad.pdf"),
}
# programmapper, der pakkes til download-zip (licens.key + caches udelades)
PROGRAM_MAPPE = {
    "controller": os.path.join(REPO_DIR, "Ai HVAC master"),
    "cts": os.path.join(REPO_DIR, "Ai CTS Modul"),
    "optimizer": os.path.join(REPO_DIR, "Ai Teknisk Optimizer"),
}


# ---------------------------------------------------------------------------
# Server-hemmelighed (til cookie-signering) – persisteres så sessioner overlever genstart
# ---------------------------------------------------------------------------
def _secret():
    s = os.environ.get("AICTRL_SECRET")
    if s:
        return s.encode("utf-8")
    sti = os.path.join(BASE_DIR, "secrets", "session_secret")
    try:
        if os.path.exists(sti):
            return open(sti, "rb").read()
        os.makedirs(os.path.dirname(sti), exist_ok=True)
        val = base64.urlsafe_b64encode(os.urandom(32))
        open(sti, "wb").write(val)
        return val
    except OSError:
        return b"skift-mig-i-produktion"


SECRET = _secret()


# ---------------------------------------------------------------------------
# Admin-konto (oprettes ved første start, hvis den mangler)
# ---------------------------------------------------------------------------
def _ensure_admin():
    email = os.environ.get("AICTRL_ADMIN_EMAIL", "admin@aicontrol.dk").lower()
    pw = os.environ.get("AICTRL_ADMIN_PW", "admin")
    if STORE.find_email(email):
        return
    t, err = STORE.opret_tenant("Ai Control (admin)", "Administrator", email, pw)
    if t:
        t["rolle"] = "admin"
        STORE.gem(t)
        if pw == "admin":
            print("  ! ADMIN oprettet med standard-kodeord 'admin' – skift det straks "
                  "(sæt AICTRL_ADMIN_PW).")


# ---------------------------------------------------------------------------
# Session (signeret cookie)
# ---------------------------------------------------------------------------
def _sign(payload: bytes) -> str:
    sig = hmac.new(SECRET, payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def _unsign(token: str):
    try:
        p_b64, s_b64 = token.split(".")
        payload = base64.urlsafe_b64decode(p_b64)
        sig = base64.urlsafe_b64decode(s_b64)
        good = hmac.new(SECRET, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(payload)
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


def make_session(tid, rolle):
    data = {"tid": tid, "rolle": rolle, "csrf": base64.urlsafe_b64encode(os.urandom(12)).decode(),
            "exp": int(time.time()) + 7 * 24 * 3600}
    return _sign(json.dumps(data).encode())


# ---------------------------------------------------------------------------
# HTML – layout + sider
# ---------------------------------------------------------------------------
CSS = """
*{box-sizing:border-box} body{margin:0;font-family:'Segoe UI',Arial,sans-serif;color:#1b2733;background:#eef2f6}
a{color:#1f6feb;text-decoration:none} a:hover{text-decoration:underline}
header{background:#0f1b2d;color:#fff;padding:14px 26px;display:flex;align-items:center;justify-content:space-between}
header .brand{font-size:20px;font-weight:700;letter-spacing:.3px} header .brand b{color:#38a3ff}
header nav a{color:#cfe0f5;margin-left:18px;font-size:14px} header nav a:hover{color:#fff}
.wrap{max-width:1040px;margin:0 auto;padding:26px}
.hero{background:linear-gradient(135deg,#102033,#1f6feb);color:#fff;border-radius:14px;padding:48px 40px;margin-bottom:26px}
.hero h1{font-size:34px;margin:0 0 10px} .hero p{font-size:17px;max-width:640px;color:#dce9fb;line-height:1.5}
.btn{display:inline-block;background:#1f6feb;color:#fff;padding:11px 20px;border-radius:9px;font-weight:600;border:0;cursor:pointer;font-size:15px}
.btn:hover{background:#1559c0;text-decoration:none} .btn.ghost{background:#fff;color:#1f6feb;border:1px solid #1f6feb}
.btn.light{background:#fff;color:#102033} .btn.sm{padding:7px 13px;font-size:13px} .btn.danger{background:#b00020}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:18px}
.card{background:#fff;border:1px solid #e3e9f0;border-radius:12px;padding:22px}
.card h3{margin:0 0 6px;color:#102033} .price{font-size:26px;font-weight:700;color:#1f6feb;margin:8px 0}
.price small{font-size:13px;color:#5b6b7b;font-weight:500}
.tag{display:inline-block;font-size:11px;font-weight:700;padding:2px 9px;border-radius:20px;background:#e8f0fe;color:#1559c0;margin-bottom:8px}
.tag.ok{background:#e4f5ea;color:#137333} .tag.warn{background:#fdecec;color:#b00020} .tag.muted{background:#eef2f6;color:#5b6b7b}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:11px 14px;border-bottom:1px solid #eef2f6;font-size:14px} th{background:#f6f9fc;color:#5b6b7b;font-size:12px;text-transform:uppercase;letter-spacing:.4px}
.flash{padding:12px 16px;border-radius:9px;margin-bottom:18px;font-size:14px}
.flash.ok{background:#e4f5ea;color:#137333;border:1px solid #b7e2c6} .flash.err{background:#fdecec;color:#b00020;border:1px solid #f3c2c2}
form.box{background:#fff;border:1px solid #e3e9f0;border-radius:12px;padding:26px;max-width:460px;margin:0 auto}
label{display:block;font-size:13px;color:#5b6b7b;margin:12px 0 4px;font-weight:600}
input,select{width:100%;padding:10px 12px;border:1px solid #c9d6e2;border-radius:8px;font-size:15px}
h2{color:#102033} .muted{color:#5b6b7b;font-size:13px} .right{text-align:right}
.note{background:#fff8e6;border:1px solid #f0dca0;border-radius:9px;padding:12px 15px;font-size:13px;color:#6b5600;margin:14px 0}
footer{color:#5b6b7b;font-size:12px;text-align:center;padding:30px}
"""


def esc(s):
    return html.escape(str(s if s is not None else ""))


def layout(title, body, session=None, flash=None):
    nav = []
    if session:
        nav.append('<a href="/dashboard">Mit overblik</a>')
        nav.append('<a href="/bestil">Bestil / forny</a>')
        if session.get("rolle") == "admin":
            nav.append('<a href="/admin">Admin</a>')
        nav.append('<a href="/logout">Log ud</a>')
    else:
        nav.append('<a href="/login">Log ind</a>')
        nav.append('<a href="/opret">Opret konto</a>')
    fl = ""
    if flash:
        kind, msg = flash
        fl = f'<div class="flash {kind}">{esc(msg)}</div>'
    return ("<!doctype html><html lang='da'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)} · Ai Control</title><style>{CSS}</style></head><body>"
            "<header><div class='brand'>Ai<b>Control</b> &nbsp;·&nbsp; Kundeportal</div>"
            f"<nav>{''.join(nav)}</nav></header><div class='wrap'>{fl}{body}</div>"
            "<footer>Ai Control · Humitech ApS · Kundeportal</footer></body></html>")


def page_landing(session, flash):
    cards = []
    for pid in ("controller", "cts", "optimizer"):
        p = PC.PRODUKTER[pid]
        pris = (f"{p['pris_engang']:,} kr <small>engang</small>".replace(",", ".")
                if p["pris_engang"] else f"{p['pris_md']} kr <small>/md</small>")
        tag = "Program" if p["type"] == "program" else "Tilvalgsmodul"
        cards.append(
            f"<div class='card'><span class='tag'>{tag}</span><h3>{esc(p['navn'])}</h3>"
            f"<div class='price'>{pris}</div><p class='muted'>{esc(p['kort'])}</p>"
            f"<a class='btn sm ghost' href='/download/datablad/{pid}'>Datablad (PDF)</a></div>")
    cta = ('<a class="btn light" href="/dashboard">Gå til mit overblik</a>' if session
           else '<a class="btn light" href="/opret">Opret konto</a> '
                '&nbsp;<a class="btn ghost" href="/login" '
                'style="background:transparent;color:#fff;border-color:#fff">Log ind</a>')
    hero = (f"<div class='hero'><h1>Styr dine Ai Control-licenser ét sted</h1>"
            "<p>Opret din virksomhed, hent programmer og datablade, og køb eller forny "
            "moduler med licensnøgle – automatisk og med det samme. Hver kunde får sin "
            f"egen sikre konto.</p><div style='margin-top:22px'>{cta}</div></div>")
    return layout("Kundeportal", hero + "<h2>Produkter & moduler</h2><div class='grid'>"
                  + "".join(cards) + "</div>", session, flash)


def page_opret(session, flash, vals=None):
    v = vals or {}
    body = ("<h2>Opret konto</h2><p class='muted'>Opret din virksomhed som kunde. Du får "
            "din egen konto, hvor du kan hente programmer og styre dine licenser.</p>"
            "<form class='box' method='post' action='/opret'>"
            f"<label>Virksomhed *</label><input name='firma' required value=\"{esc(v.get('firma',''))}\">"
            f"<label>Kontaktperson *</label><input name='kontakt' required value=\"{esc(v.get('kontakt',''))}\">"
            f"<label>E-mail (login) *</label><input type='email' name='email' required value=\"{esc(v.get('email',''))}\">"
            f"<label>Telefon</label><input name='telefon' value=\"{esc(v.get('telefon',''))}\">"
            "<label>Kodeord * (min. 8 tegn)</label><input type='password' name='password' required minlength='8'>"
            "<div style='margin-top:18px'><button class='btn' type='submit'>Opret konto</button>"
            " &nbsp;<a href='/login'>Har du allerede en konto?</a></div></form>")
    return layout("Opret konto", body, session, flash)


def page_login(session, flash):
    body = ("<h2>Log ind</h2>"
            "<form class='box' method='post' action='/login'>"
            "<label>E-mail</label><input type='email' name='email' required>"
            "<label>Kodeord</label><input type='password' name='password' required>"
            "<div style='margin-top:18px'><button class='btn' type='submit'>Log ind</button>"
            " &nbsp;<a href='/opret'>Opret ny konto</a></div></form>")
    return layout("Log ind", body, session, flash)


def page_dashboard(session, flash):
    t = STORE.hent(session["tid"])
    if not t:
        return None
    st = STORE.status_abonnement(t)
    # programrække
    prog = PC.PRODUKTER["controller"]
    prog_row = (f"<tr><td><b>{esc(prog['navn'])}</b><div class='muted'>Program</div></td>"
                + (f"<td><span class='tag ok'>Ejet</span></td>" if t.get("controller")
                   else "<td><span class='tag muted'>Ikke anskaffet</span></td>")
                + "<td>–</td>"
                + ("<td><a class='btn sm' href='/download/pakke/controller'>Hent program</a> "
                   if t.get("controller") else "<td><a class='btn sm ghost' href='/bestil'>Køb</a> ")
                + "<a class='btn sm ghost' href='/download/datablad/controller'>Datablad</a></td></tr>")
    rows = [prog_row]
    for pid in ("cts", "optimizer"):
        p = PC.PRODUKTER[pid]
        a = st.get(pid)
        if a and a.get("aktiv"):
            status = f"<span class='tag ok'>Aktiv</span> <span class='muted'>{a['dage_tilbage']} dage</span>"
            dl = (f"<a class='btn sm' href='/download/pakke/{pid}'>Program</a> "
                  f"<a class='btn sm' href='/download/key/{p['modul_id']}'>licens.key</a> "
                  f"<a class='btn sm ghost' href='/download/datablad/{pid}'>Datablad</a> "
                  f"<a class='btn sm ghost' href='/bestil'>Forny</a>")
            udl = esc(a.get("slut", ""))
        elif a and a.get("udloebet"):
            status = "<span class='tag warn'>Udløbet</span>"
            dl = (f"<a class='btn sm' href='/bestil'>Forny</a> "
                  f"<a class='btn sm ghost' href='/download/datablad/{pid}'>Datablad</a>")
            udl = esc(a.get("slut", ""))
        else:
            status = "<span class='tag muted'>Ikke aktiv</span>"
            dl = (f"<a class='btn sm ghost' href='/bestil'>Bestil</a> "
                  f"<a class='btn sm ghost' href='/download/datablad/{pid}'>Datablad</a>")
            udl = "–"
        rows.append(f"<tr><td><b>{esc(p['navn'])}</b><div class='muted'>Modul · {p['pris_md']} kr/md</div></td>"
                    f"<td>{status}</td><td>{udl}</td><td>{dl}</td></tr>")
    info = (f"<div class='card'><h3>{esc(t['firma'])}</h3>"
            f"<p class='muted'>Kontakt: {esc(t['kontakt'])} &nbsp;·&nbsp; {esc(t['email'])}"
            f"{' · ' + esc(t['telefon']) if t.get('telefon') else ''}<br>"
            f"Tenant-id: <code>{esc(t['id'])}</code> &nbsp;·&nbsp; oprettet {esc(t['oprettet'])}</p></div>")
    body = (f"<h2>Mit overblik</h2>{info}<div style='height:16px'></div>"
            "<table><tr><th>Produkt / modul</th><th>Status</th><th>Udløber</th><th>Handling</th></tr>"
            + "".join(rows) + "</table>"
            "<p style='margin-top:18px'><a class='btn' href='/bestil'>Bestil eller forny moduler</a></p>")
    return layout("Mit overblik", body, session, flash)


def page_bestil(session, flash):
    t = STORE.hent(session["tid"])
    opts = []
    for pid in ("controller", "cts", "optimizer"):
        p = PC.PRODUKTER[pid]
        label = (f"{p['navn']} – {p['pris_engang']} kr (engang)" if p["type"] == "program"
                 else f"{p['navn']} – {p['pris_md']} kr/md")
        opts.append(f"<option value='{pid}'>{esc(label)}</option>")
    perioder = "".join(f"<option value='{m}'>{esc(n)}</option>" for n, m in PC.PERIODER.items())
    note = "" if PC.kan_signere() else ("<div class='note'>Bemærk: serveren mangler den private "
                                        "signeringsnøgle, så licensnøgler kan ikke udstedes endnu "
                                        "(se LÆS MIG.txt).</div>")
    body = (f"<h2>Bestil / forny</h2>{note}"
            "<p class='muted'>Vælg produkt og periode. Ved køb signeres licensnøglen automatisk "
            "og lægges klar i dit overblik med det samme. (Betaling er en demo-markering her – "
            "koble til betalingsudbyder i drift.)</p>"
            "<form class='box' method='post' action='/bestil'>"
            f"<input type='hidden' name='_csrf' value='{esc(session.get('csrf',''))}'>"
            f"<label>Produkt / modul</label><select name='produkt'>{''.join(opts)}</select>"
            f"<label>Abonnementsperiode (moduler)</label><select name='maaneder'>{perioder}</select>"
            "<div style='margin-top:18px'><button class='btn' type='submit'>Gennemfør køb</button>"
            " &nbsp;<a href='/dashboard'>Tilbage</a></div></form>")
    return layout("Bestil / forny", body, session, flash)


def page_admin(session, flash):
    rows = []
    for t in STORE.alle():
        if t.get("rolle") == "admin":
            continue
        st = STORE.status_abonnement(t)
        mods = []
        for pid, a in st.items():
            navn = PC.PRODUKTER.get(pid, {}).get("navn", pid)
            cls = "ok" if a.get("aktiv") else ("warn" if a.get("udloebet") else "muted")
            mods.append(f"<span class='tag {cls}'>{esc(navn)}</span> "
                        f"<form method='post' action='/admin/tilbagekald' style='display:inline'>"
                        f"<input type='hidden' name='_csrf' value='{esc(session.get('csrf',''))}'>"
                        f"<input type='hidden' name='tid' value='{esc(t['id'])}'>"
                        f"<input type='hidden' name='produkt' value='{esc(pid)}'>"
                        f"<button class='btn sm danger' title='Tilbagekald'>×</button></form>")
        ctrl = "✔" if t.get("controller") else "–"
        rows.append(f"<tr><td><b>{esc(t['firma'])}</b><div class='muted'>{esc(t['id'])}</div></td>"
                    f"<td>{esc(t['kontakt'])}<div class='muted'>{esc(t['email'])}</div></td>"
                    f"<td class='right'>{ctrl}</td><td>{' '.join(mods) or '<span class=muted>ingen</span>'}</td></tr>")
    body = ("<h2>Admin – alle kunder</h2>"
            "<p class='muted'>Overblik over tenants og deres licenser. × tilbagekalder et abonnement.</p>"
            "<table><tr><th>Virksomhed</th><th>Kontakt</th><th>Program</th><th>Moduler (× = tilbagekald)</th></tr>"
            + ("".join(rows) or "<tr><td colspan=4 class='muted'>Ingen kunder endnu.</td></tr>")
            + "</table>")
    return layout("Admin", body, session, flash)


# ---------------------------------------------------------------------------
# Pakke-bygning (release-zip pr. produkt – licens.key/caches udelades)
# ---------------------------------------------------------------------------
def byg_pakker():
    os.makedirs(PC.PAKKER_DIR, exist_ok=True)
    for pid, mappe in PROGRAM_MAPPE.items():
        zpath = os.path.join(PC.PAKKER_DIR, PC.PRODUKTER[pid]["pakke"])
        if os.path.exists(zpath) or not os.path.isdir(mappe):
            continue
        try:
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
                for root, dirs, files in os.walk(mappe):
                    dirs[:] = [d for d in dirs if d not in ("__pycache__", "secrets")]
                    for fn in files:
                        if fn == "licens.key" or fn.endswith(".pyc"):
                            continue   # kundens egen nøgle udstedes separat
                        full = os.path.join(root, fn)
                        arc = os.path.join(PC.PRODUKTER[pid]["navn"],
                                           os.path.relpath(full, mappe))
                        z.write(full, arc)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# HTTP-handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "AiControlPortal/1.0"

    # ---- hjælpere ----
    def _session(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if part.strip().startswith("sid="):
                return _unsign(part.strip()[4:])
        return None

    def _send(self, code, body, ctype="text/html; charset=utf-8", cookie=None, headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        for k, v in (headers or {}):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _flash(self, q):
        if "ok" in q:
            return ("ok", q["ok"][0])
        if "err" in q:
            return ("err", q["err"][0])
        return None

    def _form(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8") if n else ""
        d = urllib.parse.parse_qs(raw)
        return {k: v[0] for k, v in d.items()}

    def _file(self, path, download_name=None):
        if not path or not os.path.isfile(path):
            return self._send(404, layout("Ikke fundet", "<h2>Filen findes ikke (endnu).</h2>"
                                          "<p class='muted'>Kontakt Ai Control hvis problemet fortsætter.</p>"))
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        with open(path, "rb") as f:
            data = f.read()
        hdrs = []
        if download_name:
            hdrs.append(("Content-Disposition", f'attachment; filename="{download_name}"'))
        self._send(200, data, ctype, headers=hdrs)

    # ---- GET ----
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        q = urllib.parse.parse_qs(u.query)
        flash = self._flash(q)
        session = self._session()

        if path == "/":
            return self._send(200, page_landing(session, flash))
        if path == "/opret":
            return self._send(200, page_opret(session, flash))
        if path == "/login":
            return self._send(200, page_login(session, flash))
        if path == "/logout":
            return self._redirect("/?ok=" + urllib.parse.quote("Du er logget ud."),
                                  cookie="sid=; Path=/; Max-Age=0")
        if path == "/dashboard":
            if not session:
                return self._redirect("/login?err=" + urllib.parse.quote("Log venligst ind."))
            pg = page_dashboard(session, flash)
            return self._send(200, pg or layout("Fejl", "<p>Konto ikke fundet.</p>"))
        if path == "/bestil":
            if not session:
                return self._redirect("/login?err=" + urllib.parse.quote("Log venligst ind."))
            return self._send(200, page_bestil(session, flash))
        if path == "/admin":
            if not session or session.get("rolle") != "admin":
                return self._redirect("/login?err=" + urllib.parse.quote("Kun for administrator."))
            return self._send(200, page_admin(session, flash))

        # downloads
        if path.startswith("/download/datablad/"):
            pid = path.rsplit("/", 1)[-1]
            return self._file(DATABLAD_STI.get(pid), os.path.basename(DATABLAD_STI.get(pid, "")))
        if path.startswith("/download/key/"):
            if not session:
                return self._redirect("/login")
            modul = path.rsplit("/", 1)[-1]
            p = os.path.join(STORE.dir(session["tid"]), f"licens-{modul}.key")
            return self._file(p, "licens.key")      # kunden gemmer som licens.key i programmappen
        if path.startswith("/download/pakke/"):
            if not session:
                return self._redirect("/login")
            pid = path.rsplit("/", 1)[-1]
            zname = PC.PRODUKTER.get(pid, {}).get("pakke")
            return self._file(os.path.join(PC.PAKKER_DIR, zname or ""), zname)

        return self._send(404, layout("Ikke fundet", "<h2>Siden findes ikke.</h2>"
                                       "<p><a href='/'>Til forsiden</a></p>", session))

    do_HEAD = do_GET

    # ---- POST ----
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        session = self._session()
        form = self._form()

        if path == "/opret":
            req = ("firma", "kontakt", "email", "password")
            if not all(form.get(k) for k in req):
                return self._send(200, page_opret(None, ("err", "Udfyld alle påkrævede felter."), form))
            if len(form["password"]) < 8:
                return self._send(200, page_opret(None, ("err", "Kodeord skal være mindst 8 tegn."), form))
            t, err = STORE.opret_tenant(form["firma"], form["kontakt"], form["email"],
                                        form["password"], form.get("telefon", ""))
            if err:
                return self._send(200, page_opret(None, ("err", err), form))
            cookie = "sid=" + make_session(t["id"], t["rolle"]) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
            return self._redirect("/dashboard?ok=" + urllib.parse.quote("Velkommen! Din konto er oprettet."), cookie)

        if path == "/login":
            t = STORE.find_email(form.get("email", ""))
            if t and PC.verify_pw(form.get("password", ""), t.get("pw", "")):
                cookie = "sid=" + make_session(t["id"], t.get("rolle", "kunde")) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                dest = "/admin" if t.get("rolle") == "admin" else "/dashboard"
                return self._redirect(dest + "?ok=" + urllib.parse.quote("Du er logget ind."), cookie)
            return self._send(200, page_login(None, ("err", "Forkert e-mail eller kodeord.")))

        # herfra kræves login + gyldig CSRF
        if not session:
            return self._redirect("/login")
        if form.get("_csrf") != session.get("csrf"):
            return self._redirect("/dashboard?err=" + urllib.parse.quote("Sikkerhedstoken udløbet – prøv igen."))

        if path == "/bestil":
            t = STORE.hent(session["tid"])
            lic, err = STORE.udsted_licens(t, form.get("produkt", ""), form.get("maaneder", "1"))
            if err:
                return self._redirect("/bestil?err=" + urllib.parse.quote(err))
            navn = PC.PRODUKTER.get(form.get("produkt", ""), {}).get("navn", "")
            return self._redirect("/dashboard?ok=" + urllib.parse.quote(
                f"{navn} er aktiveret. Licensnøgle er klar til download."))

        if path == "/admin/tilbagekald":
            if session.get("rolle") != "admin":
                return self._redirect("/login")
            t = STORE.hent(form.get("tid", ""))
            if t:
                STORE.tilbagekald(t, form.get("produkt", ""))
            return self._redirect("/admin?ok=" + urllib.parse.quote("Abonnement tilbagekaldt."))

        return self._send(404, "Ukendt")

    def log_message(self, *a):
        pass        # stilhed i konsollen


def main():
    os.makedirs(PC.TENANTS_DIR, exist_ok=True)
    _ensure_admin()
    byg_pakker()
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    print("=" * 60)
    print("  Ai Control Kundeportal")
    print(f"  Åbn:  http://localhost:{port}")
    print(f"  Signering (privat nøgle): {'OK' if PC.kan_signere() else 'MANGLER'}")
    print("  Stop med Ctrl+C")
    print("=" * 60)
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
