"""Tests for Real-Time Mobile OTP, OAuth Login, WebAuthn Passkeys, Usage Details & Hex DB Storage."""

from fastapi.testclient import TestClient

from app.core.security import decode_json_hex
from tests.test_phase1_phase2 import clean_state, client  # noqa: F401


def test_realtime_mobile_otp_and_hex_storage(client: TestClient):
    fp = "device-mobile-web-01"
    send_resp = client.post("/auth/phone/send-otp", json={"phone": "+91 9876543210", "device_fingerprint": fp})
    assert send_resp.status_code == 200
    sdata = send_resp.json()
    assert sdata["phone_normalized"] == "+919876543210"
    assert sdata["phone_hex"] == "+919876543210".encode("utf-8").hex()
    assert len(sdata["local_otp_preview"]) == 6

    # Reject wrong OTP
    bad_resp = client.post(
        "/auth/phone/verify-otp",
        json={
            "challenge_id": sdata["challenge_id"],
            "phone": "+91 9876543210",
            "otp_code": "000000" if sdata["local_otp_preview"] != "000000" else "999999",
            "device_fingerprint": fp,
        },
    )
    assert bad_resp.status_code == 401

    # Verify real OTP -> JWT + HexDB record
    ok_resp = client.post(
        "/auth/phone/verify-otp",
        json={
            "challenge_id": sdata["challenge_id"],
            "phone": "+91 9876543210",
            "otp_code": sdata["local_otp_preview"],
            "device_fingerprint": fp,
        },
    )
    assert ok_resp.status_code == 200
    tok = ok_resp.json()
    assert tok["status"] == "authenticated"
    assert tok["access_token"]
    assert tok["hex_record_id"]

    # Replay of same challenge blocked
    replay_resp = client.post(
        "/auth/phone/verify-otp",
        json={
            "challenge_id": sdata["challenge_id"],
            "phone": "+91 9876543210",
            "otp_code": sdata["local_otp_preview"],
            "device_fingerprint": fp,
        },
    )
    assert replay_resp.status_code == 401


def test_oauth_and_passkey_and_profile_usage_hex(client: TestClient):
    fp = "device-webauthn-01"
    # 1. Google OAuth Login
    g_resp = client.post(
        "/auth/oauth/login",
        json={
            "provider": "google",
            "email": "alice@gmail.com",
            "display_name": "Alice Google",
            "device_fingerprint": fp,
        },
    )
    assert g_resp.status_code == 200
    g_tok = g_resp.json()["access_token"]
    assert g_tok

    # 2. GitHub OAuth Login
    gh_resp = client.post(
        "/auth/oauth/login",
        json={
            "provider": "github",
            "email": "alice@users.noreply.github.com",
            "display_name": "Alice GH",
            "device_fingerprint": fp,
        },
    )
    assert gh_resp.status_code == 200
    assert gh_resp.json()["access_token"]

    # 3. Passkey Registration + Single-Use Challenge Replay Defense + Passkey Login
    reg_opts = client.post(
        "/auth/passkey/register/options",
        json={"email": "alice@gmail.com", "rp_id": "127.0.0.1", "device_fingerprint": fp},
    )
    assert reg_opts.status_code == 200
    ch_hex = reg_opts.json()["challenge_hex"]
    cred_hex = "aabbccddeeff00112233445566778899"
    pub_hex = "11223344556677889900aabbccddeeff"

    reg_ver = client.post(
        "/auth/passkey/register/verify",
        json={
            "email": "alice@gmail.com",
            "challenge_hex": ch_hex,
            "credential_id_hex": cred_hex,
            "public_key_hex": pub_hex,
            "rp_id": "127.0.0.1",
            "device_name": "Windows Hello",
            "device_fingerprint": fp,
        },
    )
    assert reg_ver.status_code == 200
    assert reg_ver.json()["status"] == "passkey_registered"

    login_opts = client.post("/auth/passkey/login/options", json={"email": "alice@gmail.com", "rp_id": "127.0.0.1"})
    assert login_opts.status_code == 200
    l_ch = login_opts.json()["challenge_hex"]
    assert cred_hex in login_opts.json()["allow_credential_ids_hex"]

    login_ver = client.post(
        "/auth/passkey/login/verify",
        json={
            "challenge_hex": l_ch,
            "credential_id_hex": cred_hex,
            "authenticator_data_hex": "deadbeef",
            "client_data_json_hex": "cafebabe",
            "device_fingerprint": fp,
        },
    )
    assert login_ver.status_code == 200
    p_tok = login_ver.json()["access_token"]
    assert p_tok

    # Challenge replay must fail
    replay_pk = client.post(
        "/auth/passkey/login/verify",
        json={
            "challenge_hex": l_ch,
            "credential_id_hex": cred_hex,
            "device_fingerprint": fp,
        },
    )
    assert replay_pk.status_code == 401

    # 4. Inspect Profile, Usage Details & Hex DB Records
    prof = client.get(
        "/auth/me/profile-usage",
        headers={"Authorization": f"Bearer {p_tok}", "X-Device-Fingerprint": fp},
    )
    assert prof.status_code == 200
    pdata = prof.json()
    assert pdata["credentials"]["identity"] == "alice@gmail.com"
    assert pdata["credentials"]["passkeys_count"] == 1
    assert pdata["hex_database"]["encoding"] == "lowercase_hexadecimal_utf8"
    assert pdata["hex_database"]["records_count"] >= 2
    first_hex = pdata["hex_database"]["recent_records"][0]["hex_payload"]
    int(first_hex, 16)  # Valid pure hexadecimal string
    decoded = decode_json_hex(first_hex)
    assert decoded["identity_hex"] == "alice@gmail.com".encode("utf-8").hex()
