"""Phase 10 tests: Security Headers, System Security Audit, and GDPR Cascade Account Deletion."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.rate_limit import rate_limiter
from app.db.database import SessionLocal
from app.db.models import ModelContainer, User
from tests.test_phase1_phase2 import (
    _SimulatedClock,
    _login_full,
    _register_and_enable_mfa,
    _totp_now,
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)


def test_security_headers_and_audit_endpoint(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "geolocation=()" in r.headers["Permissions-Policy"]
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]

    # Unauthenticated audit rejected
    assert client.get("/system/security-audit").status_code == 401

    users = load_json("users.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()
    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        token, _ = _login_full(client, alice, secret, clock)
        headers = {"Authorization": f"Bearer {token}", "X-Device-Fingerprint": alice["device_fingerprint"]}

        audit = client.get("/system/security-audit", headers=headers)
        assert audit.status_code == 200
        body = audit.json()
        assert body["local_only"] is True
        assert body["gdpr_account_delete_supported"] is True
        assert body["vault_unlocked_in_ram"] is False


def test_gdpr_cascade_account_deletion(client: TestClient):
    users = load_json("users.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()

    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        token, _ = _login_full(client, alice, secret, clock)
        headers = {"Authorization": f"Bearer {token}", "X-Device-Fingerprint": alice["device_fingerprint"]}

        # Create a container & unlock vault
        assert client.post("/vault/unlock", headers=headers, json={"password": alice["password"]}).status_code == 200
        assert client.post(
            "/containers",
            headers=headers,
            json={
                "container_id": "ctr-gdpr-test",
                "display_name": "GDPR Container",
                "provider": "ollama",
                "model_name": "llama3.2",
                "is_local": True,
                "privacy_level": "full_private",
            },
        ).status_code == 200

        # Wrong password rejected
        clock.advance(31)
        bad_pw = client.request(
            "DELETE",
            "/auth/account",
            headers=headers,
            json={"password": "WrongPassword12345!", "totp_code": _totp_now(secret, clock)},
        )
        assert bad_pw.status_code == 401

        # Valid password + fresh TOTP deletes account & all owned resources
        rate_limiter.reset()
        clock.advance(31)
        ok_del = client.request(
            "DELETE",
            "/auth/account",
            headers=headers,
            json={"password": alice["password"], "totp_code": _totp_now(secret, clock)},
        )
        assert ok_del.status_code == 200

        # Subsequent authenticated request fails because user/session are gone
        assert client.get("/containers", headers=headers).status_code == 401

        with SessionLocal() as db:
            assert db.query(User).filter(User.email == alice["email"]).first() is None
            assert db.query(ModelContainer).filter(ModelContainer.id == "ctr-gdpr-test").first() is None
