"""Server-side security helpers: hashing, TOTP, rate limiting."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import defaultdict, deque

# --- auth-hash storage -------------------------------------------------------
# The browser never sends the master password. It sends an "auth hash" derived
# from it (PBKDF2 -> HKDF). We hash that again with scrypt so a leaked database
# cannot be replayed to log in.

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1


def hash_auth(auth_hash: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(auth_hash.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
                            p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_auth(auth_hash: str, stored: str) -> bool:
    try:
        _, n, r, p, salt_b64, digest_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        digest = hashlib.scrypt(auth_hash.encode(), salt=salt, n=int(n), r=int(r), p=int(p),
                                maxmem=64 * 1024 * 1024, dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


# Used to spend the same time on unknown usernames as on real ones.
_DUMMY_HASH = hash_auth("dummy-auth-hash-for-timing")


def burn_time(auth_hash: str) -> None:
    verify_auth(auth_hash, _DUMMY_HASH)


def fake_salt(secret: bytes, username: str) -> str:
    """Deterministic salt for unknown users so /prelogin doesn't reveal which accounts exist."""
    mac = hmac.new(secret, b"prelogin:" + username.encode(), hashlib.sha256).digest()
    return base64.b64encode(mac[:16]).decode()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --- TOTP (RFC 6238) -----------------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_code(secret: str, step: int, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def verify_totp(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """Returns the matched time step (to store, preventing replay) or None."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != 6:
        return None
    current = int((now if now is not None else time.time()) // 30)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(_totp_code(secret, step), code):
            return step
    return None


# --- brute-force protection ----------------------------------------------------

class RateLimiter:
    """Counts failures per key in a sliding window; locks the key out once exceeded."""

    def __init__(self, max_failures: int, window_seconds: int):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        while q and q[0] <= now - self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Seconds until the key may try again (0 = allowed)."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) >= self.max_failures:
                return max(1, int(q[0] + self.window - now))
            if not q:
                self._failures.pop(key, None)
            return 0

    def fail(self, key: str) -> None:
        with self._lock:
            self._failures[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
