# pwManager

A small, self-hosted, **zero-knowledge** password manager. You run it on your own server and use it from any browser.

All encryption happens in your browser. The server never sees your master password or any of your passwords. It stores only ciphertext, so even someone with full access to the server or the database can't read your vault.

## Features

- **Zero-knowledge encryption**: PBKDF2-SHA256 (600k iterations) → HKDF → AES-256-GCM, all through the browser's Web Crypto API
- Multiple accounts. Registration closes by default after the first account is created
- Items with name, username, password, website, folder, notes, favorite flag, and **password history**
- **Built-in authenticator**: store a site's TOTP secret and get live 2FA codes
- **Two-factor login** for the vault itself (TOTP, with replay protection)
- **Password generator** and strength meter
- **Security report**: weak, reused and old passwords, plus an optional breach check against Have I Been Pwned (k-anonymity: only 5 hash characters leave your browser)
- **Import** from Bitwarden, Chrome, Firefox, 1Password or any other CSV, from pwManager backups, and from the **old Python version** (`.key` + `.pass` files)
- **Export** as an encrypted backup (.json) or a plain CSV
- Auto-lock after inactivity, clipboard auto-clear, search, keyboard shortcuts (`/` to search, `n` for a new item), dark mode, works on phones
- Hardened server: brute-force lockout, CSRF protection, strict CSP, HttpOnly/SameSite cookies, session list with remote logout, no third-party JS

## How the encryption works

```
master password ──PBKDF2(salt, 600k)──► master key ──HKDF──┬─► encryption key ──wraps──► vault key (random AES-256)
                                                           └─► auth hash ──► server (stored as scrypt hash)
vault key ──AES-256-GCM──► each item  ──► server stores ciphertext only
```

Changing your master password only re-wraps the vault key; the items themselves are not touched.
**If you forget your master password, nobody can recover your vault.** Keep an encrypted backup.

## Deploying on a Linux server (Docker, recommended)

Browsers only allow Web Crypto over **HTTPS**, so the app needs a domain (or subdomain) and a TLS certificate. Caddy handles that automatically.

```bash
# 1. Copy this folder to the server, e.g. /srv/pwmanager
cd /srv/pwmanager
docker compose up -d --build          # app now listens on 127.0.0.1:8000

# 2. HTTPS with Caddy (install: https://caddyserver.com/docs/install)
#    Point DNS for vault.yourdomain.com at the server and open ports 80/443, then:
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile   # edit the domain name first
sudo systemctl reload caddy
```

Open `https://vault.yourdomain.com` and create your account. Registration then closes automatically.

If you prefer nginx, see `deploy/nginx.conf`. To run without Docker, see `deploy/pwmanager.service` (systemd, with sandboxing).

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PWM_DATA_DIR` | `./data` (`/data` in Docker) | Location of the SQLite database and server secret |
| `PWM_REGISTRATION` | `auto` | `auto` = open until the first account exists; `true` / `false` |
| `PWM_COOKIE_SECURE` | `true` | Set to `false` only for local HTTP development |
| `PWM_SESSION_IDLE_MINUTES` | `60` | Server-side session idle timeout |
| `PWM_SESSION_MAX_HOURS` | `24` | Absolute session lifetime |
| `PWM_MAX_LOGIN_FAILURES` | `5` | Failed logins per account before lockout |
| `PWM_LOCKOUT_MINUTES` | `15` | Lockout window |

To add a second user (e.g. family), temporarily set `PWM_REGISTRATION=true` and restart.

### Backups

`deploy/backup.sh` takes a consistent snapshot of the database while the app is running:

```bash
0 3 * * *  /srv/pwmanager/deploy/backup.sh /srv/pwmanager/data /srv/backups
```

You can also download an encrypted backup from **Settings → Export & backup**. It can be restored with the master password that was in use when it was made.

## Migrating from the old version

In **Settings → Import → Old pwManager**, select your `.key` file and its matching `.pass` file. They are decrypted in the browser and re-encrypted with your new vault key. Do this once per key/pass pair. Afterwards, delete the old files: the `.key` file decrypts them without any password.

## Local development

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt   # Windows: .venv\Scripts\pip
PWM_COOKIE_SECURE=false .venv/bin/uvicorn app.main:create_app --factory --reload
# open http://localhost:8000   (localhost counts as a secure context)
.venv/bin/pytest
```

## Project layout

```
app/          FastAPI backend (config, SQLite, security helpers, API)
static/       Frontend: index.html, css/, js/ (app.js, crypto.js, util.js). No build step
tests/        API tests
deploy/       Caddy / nginx / systemd / backup script
```
