"""Comprehensive security & functional test suite for Phase 1 (Auth) and Phase 2 (API Vault).

Uses datasets from <repo_root>/tesing_data/.
"""

import json
from pathlib import Path
import time
from unittest.mock import patch

from fastapi.testclient import TestClient
import pyotp
import pytest

from app.core.rate_limit import rate_limiter
from app.core.security import aes_gcm_decrypt, derive_vault_key
from app.db.database import Base, SessionLocal, engine
from app.db.models import APIKey, AuditLog, User
from app.main import app
from app.vault.service import vault_ram_store

TESTING_DATA_DIR = Path(__file__).resolve().parents[2] / "tesing_data"


def load_json(name: str) -> dict:
    return json.loads((TESTING_DATA_DIR / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def clean_state():
    """Reset DB, RAM vault, and rate-limiter before every test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    vault_ram_store.lock_all()
    rate_limiter.reset()
    yield
    vault_ram_store.lock_all()
    rate_limiter.reset()


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def _register_and_enable_mfa(client: TestClient, user_data: dict) -> tuple[str, list[str]]:
    """Helper to complete full 4-step registration + MFA setup."""
    reg = client.post("/auth/register", json=user_data)
    assert reg.status_code == 200
    vtoken = reg.json()["local_verification_token"]
    assert vtoken is not None

    ver = client.post("/auth/verify-email", json={"email": user_data["email"], "token": vtoken})
    assert ver.status_code == 200

    init = client.post(
        "/auth/mfa/setup",
        json={"email": user_data["email"], "password": user_data["password"]},
    )
    assert init.status_code == 200
    secret = init.json()["totp_secret_for_setup"]

    totp = pyotp.TOTP(secret)
    confirm = client.post(
        "/auth/mfa/confirm",
        json={
            "email": user_data["email"],
            "password": user_data["password"],
            "totp_code": totp.now(),
        },
    )
    assert confirm.status_code == 200
    backup_codes = confirm.json()["backup_codes"]
    assert len(backup_codes) == 8
    return secret, backup_codes


class _SimulatedClock:
    """Deterministic clock so tests can advance 30s TOTP windows cleanly."""

    def __init__(self) -> None:
        self.now = time.time()

    def advance(self, seconds: int = 31) -> None:
        self.now += seconds

    def time(self) -> float:
        return self.now


def _totp_now(secret: str, clock: _SimulatedClock) -> str:
    return pyotp.TOTP(secret).at(int(clock.time()))


def _login_full(client: TestClient, user_data: dict, secret: str, clock: _SimulatedClock) -> tuple[str, str]:
    rate_limiter.reset()
    s1 = client.post("/auth/login/step1", json=user_data)
    assert s1.status_code == 200
    pre_auth = s1.json()["pre_auth_token"]

    clock.advance(31)
    s2 = client.post(
        "/auth/login/step2-mfa",
        json={
            "pre_auth_token": pre_auth,
            "totp_code": _totp_now(secret, clock),
            "device_fingerprint": user_data["device_fingerprint"],
        },
    )
    assert s2.status_code == 200
    body = s2.json()
    assert body["status"] == "authenticated"
    return body["access_token"], body["refresh_token"]


def test_health_and_security_txt(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["host"] == "127.0.0.1"

    sec = client.get("/.well-known/security.txt")
    assert sec.status_code == 200
    assert "Scope:" in sec.text


def test_weak_passwords_rejected(client: TestClient):
    users = load_json("users.json")
    for idx, weak_pw in enumerate(users["weak_passwords"]):
        rate_limiter.reset()
        r = client.post(
            "/auth/register",
            json={
                "email": f"weak{idx}@hybridmind.local",
                "password": weak_pw,
                "device_fingerprint": "device-fp-12345678",
            },
        )
        assert r.status_code in (400, 422)


def test_brute_force_lockout_and_sqli_safety(client: TestClient):
    users = load_json("users.json")
    attacks = load_json("attack_payloads.json")
    alice = users["valid_users"][0]
    _register_and_enable_mfa(client, alice)

    # Brute force 5 wrong passwords
    for wrong_pw in attacks["brute_force_wrong_passwords"]:
        rate_limiter.reset()
        r = client.post(
            "/auth/login/step1",
            json={
                "email": alice["email"],
                "password": wrong_pw,
                "device_fingerprint": alice["device_fingerprint"],
            },
        )
        assert r.status_code == 401

    # 6th attempt even with CORRECT password must be locked (423)
    rate_limiter.reset()
    locked = client.post("/auth/login/step1", json=alice)
    assert locked.status_code == 423

    # SQLi payloads never crash or leak data
    for sqli_email in attacks["sqli_emails"]:
        rate_limiter.reset()
        r = client.post(
            "/auth/login/step1",
            json={
                "email": sqli_email,
                "password": "anything12345",
                "device_fingerprint": "device-fp-12345678",
            },
        )
        assert r.status_code in (401, 422)


def test_untrusted_device_blocked_until_approved(client: TestClient):
    users = load_json("users.json")
    alice = users["valid_users"][0]
    unknown_dev = users["untrusted_devices"][0]
    clock = _SimulatedClock()

    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)

        rate_limiter.reset()
        s1 = client.post("/auth/login/step1", json=alice)
        pre_auth = s1.json()["pre_auth_token"]

        # Login from unknown device -> blocked, returns device_approval_token
        clock.advance(31)
        s2 = client.post(
            "/auth/login/step2-mfa",
            json={
                "pre_auth_token": pre_auth,
                "totp_code": _totp_now(secret, clock),
                "device_fingerprint": unknown_dev["device_fingerprint"],
            },
        )
        assert s2.status_code == 200
        assert s2.json()["status"] == "device_approval_required"
        approval_token = s2.json()["device_approval_token"]

        # Approve device using token + fresh TOTP
        clock.advance(31)
        app_res = client.post(
            "/auth/device/approve",
            json={
                "email": alice["email"],
                "device_approval_token": approval_token,
                "totp_code": _totp_now(secret, clock),
            },
        )
        assert app_res.status_code == 200

        # Now login from that device succeeds
        s1b = client.post("/auth/login/step1", json=alice)
        clock.advance(31)
        s2b = client.post(
            "/auth/login/step2-mfa",
            json={
                "pre_auth_token": s1b.json()["pre_auth_token"],
                "totp_code": _totp_now(secret, clock),
                "device_fingerprint": unknown_dev["device_fingerprint"],
            },
        )
        assert s2b.status_code == 200
        assert s2b.json()["status"] == "authenticated"


def test_refresh_rotation_and_reuse_revokes_family(client: TestClient):
    users = load_json("users.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()
    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        access1, refresh1 = _login_full(client, alice, secret, clock)

    # Rotate once -> valid
    rot = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh1, "device_fingerprint": alice["device_fingerprint"]},
    )
    assert rot.status_code == 200
    access2 = rot.json()["access_token"]
    assert access2 != access1

    # Replay old refresh1 -> entire family revoked!
    replay = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh1, "device_fingerprint": alice["device_fingerprint"]},
    )
    assert replay.status_code == 401

    # Even the newer access2 is now dead because family was revoked
    check = client.get("/vault/keys", headers={"Authorization": f"Bearer {access2}"})
    assert check.status_code == 401


def test_vault_encryption_scoping_jit_proxy_and_breach_containment(client: TestClient):
    users = load_json("users.json")
    keys_data = load_json("api_keys.json")
    prompts_data = load_json("container_prompts.json")
    clock = _SimulatedClock()

    alice = users["valid_users"][0]
    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        access_token, _ = _login_full(client, alice, secret, clock)
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Device-Fingerprint": alice["device_fingerprint"],
        }

        # 1. Breach containment: Vault is LOCKED initially even with valid JWT
        sample_mock = keys_data["sample_keys"][0]
        clock.advance(31)
        locked_add = client.post(
            "/vault/keys",
            headers=headers,
            json={**sample_mock, "totp_code": _totp_now(secret, clock)},
        )
        assert locked_add.status_code == 423

        # 2. Unlock Vault with user's raw password
        unlock = client.post("/vault/unlock", headers=headers, json={"password": alice["password"]})
        assert unlock.status_code == 200

        # 3. Add mock key and openai key (requires step-up TOTP)
        clock.advance(31)
        add_mock = client.post(
            "/vault/keys",
            headers=headers,
            json={**sample_mock, "totp_code": _totp_now(secret, clock)},
        )
        assert add_mock.status_code == 200
        mock_key_id = add_mock.json()["id"]

        sample_openai = keys_data["sample_keys"][1]
        clock.advance(31)
        add_openai = client.post(
            "/vault/keys",
            headers=headers,
            json={**sample_openai, "totp_code": _totp_now(secret, clock)},
        )
        assert add_openai.status_code == 200
        openai_key_id = add_openai.json()["id"]

    # 4. Write-only check: GET /vault/keys NEVER returns raw keys
    listed = client.get("/vault/keys", headers=headers)
    assert listed.status_code == 200
    assert sample_mock["raw_api_key"] not in listed.text
    assert sample_openai["raw_api_key"] not in listed.text

    # 5. AAD tamper check in DB: modifying provider breaks AES-GCM decryption
    with SessionLocal() as db:
        u = db.query(User).filter(User.email == alice["email"]).first()
        k = db.query(APIKey).filter(APIKey.id == mock_key_id).first()
        mvk = derive_vault_key(alice["password"], u.key_derivation_salt)
        # Valid AAD decrypts
        dec = aes_gcm_decrypt(mvk, k.nonce, k.encrypted_key_blob, aad=f"{u.id}:{k.id}:{k.provider}".encode())
        assert dec.decode() == sample_mock["raw_api_key"]
        # Tampered AAD fails
        with pytest.raises(Exception):
            aes_gcm_decrypt(mvk, k.nonce, k.encrypted_key_blob, aad=f"{u.id}:{k.id}:tampered".encode())

        # Audit logs contain zero raw keys
        logs_text = " ".join(log.metadata_json for log in db.query(AuditLog).all())
        assert sample_mock["raw_api_key"] not in logs_text
        assert sample_openai["raw_api_key"] not in logs_text

    # 6. JIT Proxy: authorized container succeeds
    valid_p = prompts_data["valid_prompts"][0]
    ok_infer = client.post(
        "/vault/proxy/infer",
        headers=headers,
        json={"api_key_id": mock_key_id, **valid_p},
    )
    assert ok_infer.status_code == 200
    assert sample_mock["raw_api_key"] not in ok_infer.text

    # 7. JIT Proxy: unauthorized container blocked (403)
    rogue_p = prompts_data["unauthorized_container_attempt"]
    bad_scope = client.post(
        "/vault/proxy/infer",
        headers=headers,
        json={"api_key_id": mock_key_id, **rogue_p},
    )
    assert bad_scope.status_code == 403

    # 8. JIT Proxy: budget overflow blocked (402)
    over_p = prompts_data["budget_overflow_attempt"]
    over_budget = client.post(
        "/vault/proxy/infer",
        headers=headers,
        json={"api_key_id": openai_key_id, **over_p},
    )
    assert over_budget.status_code == 402

    # 9. Breach containment: stolen JWT with wrong device fingerprint wipes session & Vault!
    bad_headers = {
        "Authorization": f"Bearer {access_token}",
        "X-Device-Fingerprint": "attacker-stolen-device-fp",
    }
    hijack = client.get("/vault/keys", headers=bad_headers)
    assert hijack.status_code == 401
    # Original session is now wiped too
    after_wipe = client.get("/vault/keys", headers=headers)
    assert after_wipe.status_code == 401


def test_honeypot_bans_scanner_ip(client: TestClient):
    attacks = load_json("attack_payloads.json")
    trap_res = client.get(attacks["honeypot_paths"][0])
    assert trap_res.status_code == 404

    # Subsequent legitimate request from same IP is banned (429)
    blocked = client.get("/health")
    assert blocked.status_code == 429
