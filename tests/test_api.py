import base64
import os
import time

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.security import _totp_code

H = {"X-Requested-With": "pwmanager"}


def b64(n=32):
    return base64.b64encode(os.urandom(n)).decode()


def cipher():
    return f"v1.{b64(12)}.{b64(48)}"


@pytest.fixture
def make_client(tmp_path):
    def _make(**overrides):
        cfg = dict(data_dir=tmp_path, registration="auto", cookie_secure=False,
                   session_idle_minutes=60, session_max_hours=24, max_login_failures=3,
                   lockout_minutes=15, secret_key=b"test-secret")
        cfg.update(overrides)
        return TestClient(create_app(Settings(**cfg)))
    return _make


@pytest.fixture
def client(make_client):
    return make_client()


def register(client, username="alice", auth=None):
    auth = auth or b64()
    body = {"username": username, "auth_hash": auth, "kdf_salt": b64(16),
            "kdf_iterations": 600_000, "protected_key": cipher()}
    r = client.post("/api/register", json=body, headers=H)
    return r, auth, body


def test_register_login_and_items(client):
    r, auth, body = register(client)
    assert r.status_code == 200, r.text
    assert r.json()["protected_key"] == body["protected_key"]
    assert client.get("/api/me").status_code == 200

    # CRUD
    r = client.post("/api/items", json={"data": cipher()}, headers=H)
    assert r.status_code == 201
    item = r.json()
    new = cipher()
    r = client.put(f"/api/items/{item['id']}", json={"data": new, "revision": item["revision"]}, headers=H)
    assert r.status_code == 200 and r.json()["revision"] == 2
    # Stale revision is rejected.
    r = client.put(f"/api/items/{item['id']}", json={"data": cipher(), "revision": 1}, headers=H)
    assert r.status_code == 409
    items = client.get("/api/items").json()["items"]
    assert [i["data"] for i in items] == [new]
    assert client.delete(f"/api/items/{item['id']}", headers=H).status_code == 200
    assert client.get("/api/items").json()["items"] == []

    # Logout, then log back in.
    client.post("/api/logout", headers=H)
    assert client.get("/api/me").status_code == 401
    r = client.post("/api/login", json={"username": "ALICE ", "auth_hash": auth}, headers=H)
    assert r.status_code == 200, r.text


def test_registration_auto_closes(client):
    assert client.get("/api/config").json()["registration_open"] is True
    register(client)
    assert client.get("/api/config").json()["registration_open"] is False
    r, _, _ = register(client, "bob")
    assert r.status_code == 403


def test_users_are_isolated(make_client):
    c = make_client(registration="true")
    register(c, "alice")
    item = c.post("/api/items", json={"data": cipher()}, headers=H).json()
    c.cookies.clear()
    register(c, "bob")
    assert c.get("/api/items").json()["items"] == []
    assert c.put(f"/api/items/{item['id']}", json={"data": cipher()}, headers=H).status_code == 404
    assert c.delete(f"/api/items/{item['id']}", headers=H).status_code == 404


def test_csrf_header_required(client):
    register(client)
    assert client.post("/api/items", json={"data": cipher()}).status_code == 403
    r = client.post("/api/items", json={"data": cipher()}, headers={**H, "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_bad_ciphertext_rejected(client):
    register(client)
    assert client.post("/api/items", json={"data": "plaintext password"}, headers=H).status_code == 422


def test_prelogin_does_not_reveal_users(client):
    _, _, body = register(client)
    real = client.post("/api/prelogin", json={"username": "alice"}, headers=H).json()
    assert real["kdf_salt"] == body["kdf_salt"]
    fake1 = client.post("/api/prelogin", json={"username": "nobody"}, headers=H).json()
    fake2 = client.post("/api/prelogin", json={"username": "nobody"}, headers=H).json()
    assert fake1 == fake2 and fake1["kdf_iterations"] == real["kdf_iterations"]


def test_login_lockout(client):
    register(client)
    client.post("/api/logout", headers=H)
    for _ in range(3):
        assert client.post("/api/login", json={"username": "alice", "auth_hash": b64()}, headers=H).status_code == 401
    r = client.post("/api/login", json={"username": "alice", "auth_hash": b64()}, headers=H)
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_change_password_revokes_other_sessions(make_client):
    a = make_client()
    _, auth, _ = register(a)
    b = make_client()
    assert b.post("/api/login", json={"username": "alice", "auth_hash": auth}, headers=H).status_code == 200

    new_auth, new_key = b64(), cipher()
    r = a.post("/api/account/password", json={
        "current_auth_hash": auth, "new_auth_hash": new_auth, "new_kdf_salt": b64(16),
        "new_kdf_iterations": 600_000, "new_protected_key": new_key}, headers=H)
    assert r.status_code == 200 and r.json()["protected_key"] == new_key
    assert a.get("/api/me").status_code == 200
    assert b.get("/api/me").status_code == 401
    b.cookies.clear()
    assert b.post("/api/login", json={"username": "alice", "auth_hash": auth}, headers=H).status_code == 401
    assert b.post("/api/login", json={"username": "alice", "auth_hash": new_auth}, headers=H).status_code == 200


def test_two_factor(client):
    _, auth, _ = register(client)
    setup = client.post("/api/2fa/setup", json={"auth_hash": auth}, headers=H).json()
    secret = setup["secret"]
    assert setup["uri"].startswith("otpauth://totp/")
    assert client.post("/api/2fa/enable", json={"code": "000000"}, headers=H).status_code == 400
    step = int(time.time() // 30)
    assert client.post("/api/2fa/enable", json={"code": _totp_code(secret, step)}, headers=H).status_code == 200

    client.post("/api/logout", headers=H)
    r = client.post("/api/login", json={"username": "alice", "auth_hash": auth}, headers=H)
    assert r.status_code == 401 and r.json()["totp_required"] is True
    # Replaying the code used for enabling is rejected; the next step's code works.
    r = client.post("/api/login", json={"username": "alice", "auth_hash": auth,
                                        "totp_code": _totp_code(secret, step)}, headers=H)
    assert r.status_code == 401
    r = client.post("/api/login", json={"username": "alice", "auth_hash": auth,
                                        "totp_code": _totp_code(secret, step + 1)}, headers=H)
    assert r.status_code == 200, r.text


def test_import_and_delete_account(client):
    _, auth, _ = register(client)
    r = client.post("/api/items/import", json={"items": [cipher() for _ in range(25)]}, headers=H)
    assert r.json() == {"imported": 25}
    assert len(client.get("/api/items").json()["items"]) == 25
    assert client.post("/api/account/delete", json={"auth_hash": b64()}, headers=H).status_code == 403
    assert client.post("/api/account/delete", json={"auth_hash": auth}, headers=H).status_code == 200
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/config").json()["registration_open"] is True


def test_security_headers_and_static(client):
    r = client.get("/")
    assert r.status_code == 200 and "pwManager" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/js/app.js").status_code == 200


def test_allowed_extension_origin(make_client):
    ext = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    c = make_client(allowed_origins=(ext,))
    register(c)
    assert c.post("/api/items", json={"data": cipher()}, headers={**H, "Origin": ext}).status_code == 201
    other = "chrome-extension://pppppppppppppppppppppppppppppppp"
    assert c.post("/api/items", json={"data": cipher()}, headers={**H, "Origin": other}).status_code == 403


def test_extension_crypto_matches_web_app():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    assert (root / "extension/lib/crypto.js").read_bytes() == (root / "static/js/crypto.js").read_bytes(), \
        "copy static/js/crypto.js to extension/lib/crypto.js"
