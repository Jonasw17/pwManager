"""pwManager - self-hosted, zero-knowledge password manager.

All vault encryption happens in the browser. The server stores:
  * a scrypt hash of a key *derived* from the master password (never the password itself)
  * the vault key, encrypted with the master key
  * vault items, each an AES-256-GCM ciphertext
"""
from __future__ import annotations

import re
import secrets
import time
import uuid
from pathlib import Path
from typing import Annotated
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from .config import Settings, load_settings
from .db import Database
from .security import (RateLimiter, burn_time, fake_salt, hash_auth, new_totp_secret,
                       token_hash, verify_auth, verify_totp)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
COOKIE_NAME = "pwm_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "pwmanager"
DEFAULT_KDF_ITERATIONS = 600_000
MAX_ITEMS_PER_USER = 10_000
USERNAME_RE = re.compile(r"^[a-z0-9_.@-]{3,64}$")

B64 = Annotated[str, Field(min_length=16, max_length=512, pattern=r"^[A-Za-z0-9+/=]+$")]
Cipher = Annotated[str, Field(min_length=10, max_length=200_000, pattern=r"^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$")]


def _norm_username(v: str) -> str:
    v = v.strip().lower()
    if not USERNAME_RE.match(v):
        raise ValueError("Username must be 3-64 chars: letters, digits, _ . @ -")
    return v


class UsernameIn(BaseModel):
    username: str

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        return _norm_username(v)


class RegisterIn(UsernameIn):
    auth_hash: B64
    kdf_salt: B64
    kdf_iterations: int = Field(ge=100_000, le=10_000_000)
    protected_key: Cipher


class LoginIn(UsernameIn):
    auth_hash: B64
    totp_code: str | None = Field(default=None, max_length=12)


class ReauthIn(BaseModel):
    auth_hash: B64


class ChangePasswordIn(BaseModel):
    current_auth_hash: B64
    new_auth_hash: B64
    new_kdf_salt: B64
    new_kdf_iterations: int = Field(ge=100_000, le=10_000_000)
    new_protected_key: Cipher


class TotpCodeIn(BaseModel):
    code: str = Field(max_length=12)


class TotpDisableIn(ReauthIn):
    code: str = Field(max_length=12)


class ItemIn(BaseModel):
    data: Cipher


class ItemUpdateIn(ItemIn):
    revision: int | None = None  # optimistic concurrency, optional


class ImportIn(BaseModel):
    items: list[Cipher] = Field(max_length=5_000)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    ip_limiter = RateLimiter(settings.max_login_failures * 4, settings.lockout_minutes * 60)
    user_limiter = RateLimiter(settings.max_login_failures, settings.lockout_minutes * 60)

    app = FastAPI(title="pwManager", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.db = db

    # ---------------------------------------------------------------- middleware
    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}:
            # CSRF: a custom header can't be sent cross-site without a CORS preflight,
            # which we never grant. Also reject mismatched Origins outright.
            if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
                return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
            origin = request.headers.get("origin")
            if (origin and urlsplit(origin).netloc != request.headers.get("host")
                    and origin.rstrip("/") not in settings.allowed_origins):
                return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)

        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self' https://api.pwnedpasswords.com; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), interest-cohort=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if path.startswith("/api/") or path in {"/", "/index.html"}:
            h["Cache-Control"] = "no-store"
        elif "Cache-Control" not in h:
            # Always revalidate (cheap 304 via ETag) so updates reach the browser immediately.
            h["Cache-Control"] = "no-cache"
        return response

    # ---------------------------------------------------------------- helpers
    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def check_limits(request: Request, username: str | None = None) -> None:
        wait = ip_limiter.retry_after("ip:" + client_ip(request))
        if username:
            wait = max(wait, user_limiter.retry_after("user:" + username))
        if wait:
            raise HTTPException(429, f"Too many failed attempts. Try again in {wait // 60 + 1} min.",
                                headers={"Retry-After": str(wait)})

    def record_failure(request: Request, username: str | None = None) -> None:
        ip_limiter.fail("ip:" + client_ip(request))
        if username:
            user_limiter.fail("user:" + username)

    def registration_open(conn) -> bool:
        if settings.registration == "true":
            return True
        if settings.registration == "false":
            return False
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    def start_session(conn, response: Response, request: Request, user_id: int) -> None:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, last_seen, ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash(token), user_id, now, now, client_ip(request),
             (request.headers.get("user-agent") or "")[:200]))
        # Opportunistic cleanup of expired sessions.
        conn.execute("DELETE FROM sessions WHERE created_at < ? OR last_seen < ?",
                     (now - settings.session_max_hours * 3600,
                      now - settings.session_idle_minutes * 60))
        response.set_cookie(COOKIE_NAME, token, max_age=settings.session_max_hours * 3600,
                            httponly=True, secure=settings.cookie_secure, samesite="strict", path="/")

    def me_payload(user) -> dict:
        return {
            "username": user["username"],
            "kdf_salt": user["kdf_salt"],
            "kdf_iterations": user["kdf_iterations"],
            "protected_key": user["protected_key"],
            "totp_enabled": bool(user["totp_secret"]),
            "created_at": user["created_at"],
        }

    def current_user(request: Request):
        token = request.cookies.get(COOKIE_NAME)
        if not token:
            raise HTTPException(401, "Not logged in")
        now = int(time.time())
        with db.connect() as conn:
            row = conn.execute(
                "SELECT s.token_hash, s.created_at AS s_created, s.last_seen, u.* FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
                (token_hash(token),)).fetchone()
            if not row:
                raise HTTPException(401, "Session expired")
            if (now - row["s_created"] > settings.session_max_hours * 3600
                    or now - row["last_seen"] > settings.session_idle_minutes * 60):
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
                raise HTTPException(401, "Session expired")
            if now - row["last_seen"] > 30:
                conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
                             (now, row["token_hash"]))
        return row


    def reauth(request: Request, user, auth_hash: str) -> None:
        check_limits(request, user["username"])
        if not verify_auth(auth_hash, user["auth_hash"]):
            record_failure(request, user["username"])
            raise HTTPException(403, "Master password is incorrect")

    # ---------------------------------------------------------------- public
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/api/config")
    def get_config():
        with db.connect() as conn:
            return {"registration_open": registration_open(conn),
                    "default_kdf_iterations": DEFAULT_KDF_ITERATIONS,
                    "auto_logout_minutes": settings.session_idle_minutes}

    @app.post("/api/prelogin")
    def prelogin(body: UsernameIn):
        with db.connect() as conn:
            row = conn.execute("SELECT kdf_salt, kdf_iterations FROM users WHERE username = ?",
                               (body.username,)).fetchone()
        if row:
            return {"kdf_salt": row["kdf_salt"], "kdf_iterations": row["kdf_iterations"]}
        return {"kdf_salt": fake_salt(settings.secret_key, body.username),
                "kdf_iterations": DEFAULT_KDF_ITERATIONS}

    @app.post("/api/register")
    def register(body: RegisterIn, request: Request, response: Response):
        check_limits(request)
        now = int(time.time())
        with db.connect() as conn:
            if not registration_open(conn):
                raise HTTPException(403, "Registration is closed on this server")
            if conn.execute("SELECT 1 FROM users WHERE username = ?", (body.username,)).fetchone():
                raise HTTPException(409, "That username is taken")
            cur = conn.execute(
                "INSERT INTO users (username, auth_hash, kdf_salt, kdf_iterations, protected_key, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (body.username, hash_auth(body.auth_hash), body.kdf_salt, body.kdf_iterations,
                 body.protected_key, now, now))
            start_session(conn, response, request, cur.lastrowid)
            user = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return me_payload(user)

    @app.post("/api/login")
    def login(body: LoginIn, request: Request, response: Response):
        check_limits(request, body.username)
        with db.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
            if not user:
                burn_time(body.auth_hash)
                record_failure(request, body.username)
                raise HTTPException(401, "Wrong username or master password")
            if not verify_auth(body.auth_hash, user["auth_hash"]):
                record_failure(request, body.username)
                raise HTTPException(401, "Wrong username or master password")
            if user["totp_secret"]:
                if not body.totp_code:
                    return JSONResponse({"detail": "Two-factor code required", "totp_required": True},
                                        status_code=401)
                step = verify_totp(user["totp_secret"], body.totp_code, user["totp_last_step"])
                if step is None:
                    record_failure(request, body.username)
                    return JSONResponse({"detail": "Invalid two-factor code", "totp_required": True},
                                        status_code=401)
                conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user["id"]))
            user_limiter.reset("user:" + body.username)
            start_session(conn, response, request, user["id"])
        return me_payload(user)

    # ---------------------------------------------------------------- session
    @app.post("/api/logout")
    def logout(request: Request, response: Response):
        token = request.cookies.get(COOKIE_NAME)
        if token:
            with db.connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))
        response.delete_cookie(COOKIE_NAME, path="/")
        return {"ok": True}

    @app.get("/api/me")
    def me(user=Depends(current_user)):
        return me_payload(user)

    @app.get("/api/sessions")
    def list_sessions(user=Depends(current_user)):
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT token_hash, created_at, last_seen, ip, user_agent FROM sessions "
                "WHERE user_id = ? ORDER BY last_seen DESC", (user["id"],)).fetchall()
        return {"sessions": [
            {"current": r["token_hash"] == user["token_hash"], "created_at": r["created_at"],
             "last_seen": r["last_seen"], "ip": r["ip"], "user_agent": r["user_agent"]} for r in rows]}

    @app.post("/api/sessions/revoke-others")
    def revoke_other_sessions(user=Depends(current_user)):
        with db.connect() as conn:
            n = conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                             (user["id"], user["token_hash"])).rowcount
        return {"revoked": n}

    # ---------------------------------------------------------------- account
    @app.post("/api/account/password")
    def change_password(body: ChangePasswordIn, request: Request, user=Depends(current_user)):
        reauth(request, user, body.current_auth_hash)
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET auth_hash = ?, kdf_salt = ?, kdf_iterations = ?, protected_key = ?, "
                "updated_at = ? WHERE id = ?",
                (hash_auth(body.new_auth_hash), body.new_kdf_salt, body.new_kdf_iterations,
                 body.new_protected_key, int(time.time()), user["id"]))
            # Log out every other device.
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                         (user["id"], user["token_hash"]))
            fresh = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        return me_payload(fresh)

    @app.post("/api/account/delete")
    def delete_account(body: ReauthIn, request: Request, response: Response, user=Depends(current_user)):
        reauth(request, user, body.auth_hash)
        with db.connect() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        response.delete_cookie(COOKIE_NAME, path="/")
        return {"ok": True}

    @app.post("/api/2fa/setup")
    def totp_setup(body: ReauthIn, request: Request, user=Depends(current_user)):
        reauth(request, user, body.auth_hash)
        if user["totp_secret"]:
            raise HTTPException(409, "Two-factor authentication is already enabled")
        secret = new_totp_secret()
        with db.connect() as conn:
            conn.execute("UPDATE users SET totp_pending = ? WHERE id = ?", (secret, user["id"]))
        label = quote(f"pwManager:{user['username']}")
        return {"secret": secret,
                "uri": f"otpauth://totp/{label}?secret={secret}&issuer=pwManager&digits=6&period=30"}

    @app.post("/api/2fa/enable")
    def totp_enable(body: TotpCodeIn, request: Request, user=Depends(current_user)):
        check_limits(request, user["username"])
        if not user["totp_pending"]:
            raise HTTPException(400, "Start the setup first")
        step = verify_totp(user["totp_pending"], body.code, 0)
        if step is None:
            record_failure(request, user["username"])
            raise HTTPException(400, "That code is not valid - check your authenticator's clock")
        with db.connect() as conn:
            conn.execute("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, "
                         "totp_last_step = ? WHERE id = ?", (step, user["id"]))
        return {"ok": True}

    @app.post("/api/2fa/disable")
    def totp_disable(body: TotpDisableIn, request: Request, user=Depends(current_user)):
        reauth(request, user, body.auth_hash)
        if not user["totp_secret"]:
            raise HTTPException(400, "Two-factor authentication is not enabled")
        if verify_totp(user["totp_secret"], body.code, user["totp_last_step"]) is None:
            record_failure(request, user["username"])
            raise HTTPException(400, "Invalid two-factor code")
        with db.connect() as conn:
            conn.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?",
                         (user["id"],))
        return {"ok": True}

    # ---------------------------------------------------------------- vault
    def item_out(row) -> dict:
        return {"id": row["id"], "data": row["data"], "revision": row["revision"],
                "created_at": row["created_at"], "updated_at": row["updated_at"]}

    @app.get("/api/items")
    def list_items(user=Depends(current_user)):
        with db.connect() as conn:
            rows = conn.execute("SELECT * FROM items WHERE user_id = ? ORDER BY created_at",
                                (user["id"],)).fetchall()
        return {"items": [item_out(r) for r in rows]}

    def _check_quota(conn, user_id: int, adding: int) -> None:
        count = conn.execute("SELECT COUNT(*) FROM items WHERE user_id = ?", (user_id,)).fetchone()[0]
        if count + adding > MAX_ITEMS_PER_USER:
            raise HTTPException(413, f"Vault limit of {MAX_ITEMS_PER_USER} items reached")

    @app.post("/api/items", status_code=201)
    def create_item(body: ItemIn, user=Depends(current_user)):
        now = int(time.time())
        item_id = str(uuid.uuid4())
        with db.connect() as conn:
            _check_quota(conn, user["id"], 1)
            conn.execute("INSERT INTO items (id, user_id, data, created_at, updated_at) "
                         "VALUES (?, ?, ?, ?, ?)", (item_id, user["id"], body.data, now, now))
            row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        return item_out(row)

    @app.post("/api/items/import", status_code=201)
    def import_items(body: ImportIn, user=Depends(current_user)):
        now = int(time.time())
        with db.connect() as conn:
            _check_quota(conn, user["id"], len(body.items))
            conn.executemany(
                "INSERT INTO items (id, user_id, data, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                [(str(uuid.uuid4()), user["id"], data, now, now) for data in body.items])
        return {"imported": len(body.items)}

    @app.put("/api/items/{item_id}")
    def update_item(item_id: str, body: ItemUpdateIn, user=Depends(current_user)):
        now = int(time.time())
        with db.connect() as conn:
            row = conn.execute("SELECT * FROM items WHERE id = ? AND user_id = ?",
                               (item_id, user["id"])).fetchone()
            if not row:
                raise HTTPException(404, "Item not found")
            if body.revision is not None and body.revision != row["revision"]:
                raise HTTPException(409, "This item was changed on another device. Reload and retry.")
            conn.execute("UPDATE items SET data = ?, revision = revision + 1, updated_at = ? "
                         "WHERE id = ?", (body.data, now, item_id))
            row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        return item_out(row)

    @app.delete("/api/items/{item_id}")
    def delete_item(item_id: str, user=Depends(current_user)):
        with db.connect() as conn:
            n = conn.execute("DELETE FROM items WHERE id = ? AND user_id = ?",
                             (item_id, user["id"])).rowcount
        if not n:
            raise HTTPException(404, "Item not found")
        return {"ok": True}

    # ---------------------------------------------------------------- frontend
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
    return app
