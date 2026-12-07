# Ai Control Kundeportal

Multi-tenant selvbetjenings-kundeportal til Ai Control. Kunder opretter selv en
konto (= deres egen tenant/mappe), henter programmer og datablade, og køber eller
fornyer moduler. Ved køb **signerer serveren automatisk en gyldig licensnøgle** –
samme RSA-ordning som de udsendte programmer bruger, så nøglen virker direkte.

Bygget udelukkende på Pythons standardbibliotek – **ingen pip-afhængigheder**.

---

## Funktioner

- Landingsside med produkter/moduler og priser
- Onboarding: kunder opretter selv konto (egen tenant/mappe)
- Login/session (HMAC-signeret cookie), kodeord som PBKDF2-hash
- Dashboard: licenser, abonnementsstatus, downloads (program, `licens.key`, datablad)
- Selvbetjening: køb/forny/opgradér moduler → licensnøgle signeres automatisk
- Admin-overblik: alle tenants + udsted/tilbagekald licenser
- Fil-baseret lagring (én mappe pr. kunde) – ingen database at drifte

## Krav

- Python 3.8+ (ingen eksterne pakker)

## Kør lokalt

```bash
python3 webapp.py
# åbn http://localhost:8000
```

Windows: dobbeltklik `Start kundeportal.bat`. Se også `SÅDAN KØRER DU LOKALT.txt`.

Første start opretter en admin-konto (`admin@aicontrol.dk` / `admin`) – **skift
kodeordet straks** (se Konfiguration).

## Projektstruktur

```
webapp.py            Web-server + ruter + sider (start denne)
portal_core.py       Tenants, abonnementer, licenssignering (kan testes for sig)
secrets/
  noegle_privat.example.py   Skabelon – kopiér til noegle_privat.py (git-ignoreret)
  noegle_privat.py           PRIVAT nøgle (ignoreret af git)
  session_secret             Cookie-nøgle (oprettes automatisk, ignoreret)
tenants/             Én mappe pr. kunde (oprettes ved kørsel, ignoreret)
pakker/              Release-zip pr. produkt (bygges ved kørsel, ignoreret)
deploy/              systemd-service + HTTPS-eksempler til VPS
```

## Konfiguration (miljøvariabler)

| Variabel | Betydning | Standard |
|---|---|---|
| `PORT` | Lytteport | `8000` |
| `HOST` | Bind-adresse | `0.0.0.0` |
| `AICTRL_SECRET` | Nøgle til cookie-signering (sæt fast i produktion) | fil i `secrets/` |
| `AICTRL_PRIV_N` / `AICTRL_PRIV_D` | Privat RSA-signeringsnøgle (anbefales frem for fil) | – |
| `AICTRL_ADMIN_EMAIL` | Admin-login | `admin@aicontrol.dk` |
| `AICTRL_ADMIN_PW` | Admin-kodeord (sæt før første start!) | `admin` |

## Sikkerhed (læs før produktion)

- **Privat nøgle:** `secrets/noegle_privat.py` kan lave gyldige licensnøgler og er
  git-ignoreret. I produktion: brug `AICTRL_PRIV_N`/`AICTRL_PRIV_D` og undlad filen.
  Da nøgler signeres automatisk på serveren, er serverens sikkerhed afgørende.
- **Nøgle-rotation:** før portalen går offentligt online anbefales at rotere
  RSA-nøgleparret (nyt par, opdatér den offentlige nøgle i programmernes `licens.py`
  + i `portal_core.py`, og gen-signér eksisterende kundenøgler).
- **Admin-kodeord:** skift standard `admin`.
- **HTTPS:** portalen taler HTTP – sæt den bag en TLS-reverse-proxy. Se `DEPLOY.md`.
- **Backup:** tag backup af `tenants/` (kundedata) og `secrets/` (nøgler).

## Deployment på VPS

Se **[DEPLOY.md](DEPLOY.md)** – systemd-service, HTTPS (Caddy/nginx), env-opsætning.

## Begrænsning: udløb/tilbagekaldelse

Nøgleordningen signerer kun `modul + kundenavn` (ikke en udløbsdato). Portalen
styrer abonnements-udløb i sin egen database, men en allerede downloadet nøgle
udløber ikke af sig selv i programmet. Ægte udløb/spærring kræver, at nøgle-
formatet udvides med en dato (signér `modul|kunde|udløb`) og at `licens.py`
tjekker den – en afgrænset udvidelse.

## Licens

Proprietært. © Humitech ApS / Ai Control. Se `LICENSE.txt`.
