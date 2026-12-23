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
- Hidden items: mark sensitive entries as hidden so they stay off screen (list, search, folders, security report and the extension's search) until you press **Show hidden items** or `h`; it resets every time the vault locks, and the flag is encrypted with the item
- Auto-lock after inactivity, clipboard auto-clear, search, keyboard shortcuts (`/` to search, `n` for a new item, `h` to show/hide hidden items), dark mode, works on phones
- Hardened server: brute-force lockout, CSRF protection, strict CSP, HttpOnly/SameSite cookies, session list with remote logout, no third-party JS

## Chrome extension (autofill)

`extension/` is a Chrome extension that fills logins from your vault.

1. `chrome://extensions` → turn on **Developer mode** → **Load unpacked** → select the `extension` folder.
2. In the extension's settings, enter your vault address and allow access to it.
3. On the server, add `PWM_ALLOWED_ORIGINS=chrome-extension://obebapognkmghoehhmcmkdkgjekjfppd` to `.env`
   and run `sudo docker compose up -d`. The ID is fixed by the `key` in `manifest.json`.
4. Click the toolbar icon, unlock with your master password, then click **Fill**, or press **Ctrl+Shift+L**.

How it stays safe:
- It can only reach your vault's address, and it touches a page only when you click it or press the shortcut (`activeTab`).
- It decrypts locally. The unlocked vault lives in Chrome's in-memory session storage: it's never written to disk, it's wiped when Chrome closes, and it auto-locks.
- It fills only on the matching site (or its subdomains), only visible fields, the password only into password fields, and never on plain-HTTP pages.
- Copied passwords are cleared from the clipboard after 30 seconds.

Logins are matched by their **Website** field, so give imported items a URL.

## How the encryption works

```
master password ──PBKDF2(salt, 600k)──► master key ──HKDF──┬─► encryption key ──wraps──► vault key (random AES-256)
                                                           └─► auth hash ──► server (stored as scrypt hash)
vault key ──AES-256-GCM──► each item  ──► server stores ciphertext only
```

Changing your master password only re-wraps the vault key; the items themselves are not touched.
**If you forget your master password, nobody can recover your vault.** Keep an encrypted backup.

## Deploying on a Linux server (Docker)

Browsers only allow Web Crypto over **HTTPS**, so the stack includes Caddy as an HTTPS reverse proxy.
The app container is never published: it sits on an internal Docker network with no internet access, and only Caddy can reach it.
Both containers run as non-root users, with read-only filesystems, all capabilities dropped and `no-new-privileges`.
They use `restart: always`, so they come back up whenever the server boots.

```bash
cd /path/to/pwManager
cp .env.example .env              # set PWM_BIND_IP, PWM_HOSTS (e.g. your LAN IP)
mkdir -p data caddy/data caddy/config
sudo chown -R 10001:10001 data && sudo chown -R 10002:10002 caddy
sudo docker compose up -d --build
```

Then open `https://<PWM_HOSTS>:8443` and create your account. Registration then closes automatically.

**LAN use (`PWM_TLS=internal`):** Caddy signs certificates with its own local CA. To get rid of the browser warning, install
`caddy/data/caddy/pki/authorities/local/root.crt` as a trusted root on your devices
(Windows: double-click → Install Certificate → Local Machine → "Trusted Root Certification Authorities").
Keep `caddy/` private: it holds that CA's private key.

**Public domain:** set `PWM_HOSTS=vault.example.com`, `PWM_TLS=you@example.com`, and publish port 443 instead of 8443.

To update after pulling new code: `sudo docker compose up -d --build`.

### Without Docker

See `deploy/pwmanager.service` (systemd, with sandboxing) and `deploy/nginx.conf`.

### App configuration (environment variables)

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
