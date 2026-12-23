"""Runtime configuration, read from environment variables (prefix PWM_)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    # "auto": registration is open only until the first account exists.
    # "true": always open. "false": always closed.
    registration: str
    cookie_secure: bool
    session_idle_minutes: int
    session_max_hours: int
    max_login_failures: int
    lockout_minutes: int
    secret_key: bytes
    # Extra Origins allowed to call the API, e.g. the browser extension: chrome-extension://<id>
    allowed_origins: tuple[str, ...] = ()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "pwmanager.db"


def _load_secret(data_dir: Path) -> bytes:
    env = os.environ.get("PWM_SECRET_KEY")
    if env:
        return env.encode()
    path = data_dir / "secret.key"
    if path.exists():
        return path.read_bytes().strip()
    key = secrets.token_hex(32).encode()
    path.write_bytes(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("PWM_DATA_DIR", "data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    registration = os.environ.get("PWM_REGISTRATION", "auto").strip().lower()
    if registration not in {"auto", "true", "false"}:
        registration = "auto"
    return Settings(
        data_dir=data_dir,
        registration=registration,
        cookie_secure=_bool("PWM_COOKIE_SECURE", True),
        session_idle_minutes=int(os.environ.get("PWM_SESSION_IDLE_MINUTES", "60")),
        session_max_hours=int(os.environ.get("PWM_SESSION_MAX_HOURS", "24")),
        max_login_failures=int(os.environ.get("PWM_MAX_LOGIN_FAILURES", "5")),
        lockout_minutes=int(os.environ.get("PWM_LOCKOUT_MINUTES", "15")),
        secret_key=_load_secret(data_dir),
        allowed_origins=tuple(o.strip().rstrip('/') for o in os.environ.get('PWM_ALLOWED_ORIGINS', '').split(',') if o.strip()),
    )
