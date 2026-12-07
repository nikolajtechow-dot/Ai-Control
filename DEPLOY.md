# Deployment på VPS (Ubuntu/Debian)

Portalen er afhængighedsfri Python – ingen pip, ingen database. Nedenfor sættes
den op som en systemd-tjeneste, der kører 24/7, bag HTTPS.

> Rotér RSA-nøgleparret, før portalen bliver offentligt tilgængelig (se README →
> Sikkerhed). Sæt den private nøgle som miljøvariabler, ikke som fil.

## 1. Hent koden

```bash
sudo adduser --system --group --home /opt/aicontrol aicontrol
sudo -u aicontrol git clone <DIT-GITHUB-REPO> /opt/aicontrol/portal
cd /opt/aicontrol/portal
python3 --version      # kræver 3.8+
```

## 2. Hemmeligheder som miljøvariabler

Læg dem i en fil, kun root/tjenesten kan læse (IKKE i git):

```bash
sudo install -o aicontrol -g aicontrol -m 600 /dev/null /etc/aicontrol-portal.env
sudo -u aicontrol tee /etc/aicontrol-portal.env >/dev/null <<'EOF'
PORT=8000
HOST=127.0.0.1
AICTRL_SECRET=<lang-tilfældig-streng>
AICTRL_ADMIN_EMAIL=dig@firma.dk
AICTRL_ADMIN_PW=<stærkt-admin-kodeord>
AICTRL_PRIV_N=<privat-modulus>
AICTRL_PRIV_D=<privat-eksponent>
EOF
```

`HOST=127.0.0.1` gør, at portalen kun lytter lokalt – kun reverse-proxyen (HTTPS)
må være udadtil.

Generér en god `AICTRL_SECRET`:
```bash
python3 -c "import secrets;print(secrets.token_urlsafe(48))"
```

## 3. systemd-tjeneste

Kopiér `deploy/aicontrol-portal.service` til systemd og start:

```bash
sudo cp deploy/aicontrol-portal.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aicontrol-portal
sudo systemctl status aicontrol-portal
journalctl -u aicontrol-portal -f      # log
```

## 4. HTTPS (vælg én)

### A) Caddy (nemmest – automatisk TLS)
```bash
sudo apt install -y caddy
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile   # ret domænet først
sudo systemctl restart caddy
```

### B) nginx + certbot
```bash
sudo apt install -y nginx certbot python3-certbot-nginx
sudo cp deploy/nginx-aicontrol-portal.conf /etc/nginx/sites-available/aicontrol-portal
sudo ln -s /etc/nginx/sites-available/aicontrol-portal /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d portal.ditdomæne.dk
```

## 5. Firewall

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80,443/tcp
sudo ufw enable
```
(Port 8000 åbnes IKKE udadtil – kun proxyen.)

## 6. Opdatering

```bash
cd /opt/aicontrol/portal
sudo -u aicontrol git pull
sudo systemctl restart aicontrol-portal
```

## 7. Backup

```bash
sudo tar czf aicontrol-backup-$(date +%F).tgz \
    -C /opt/aicontrol/portal tenants secrets
```
`tenants/` = alle kundedata. `secrets/` = nøgler (hvis du bruger fil frem for env).
