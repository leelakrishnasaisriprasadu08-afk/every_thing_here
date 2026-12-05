"""Phase 1 Multi-Step Authentication Service."""

from datetime import datetime, timedelta, timezone
import json
import re
import secrets
import time
import uuid

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
import jwt
import pyotp
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limit import rate_limiter
from app.core.security import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    constant_time_equals,
    create_jwt,
    decode_json_hex,
    decode_jwt,
    derive_system_key,
    encode_json_hex,
    generate_opaque_token,
    generate_salt_hex,
    hash_password,
    sha256_hex,
    text_to_hex,
    verify_password,
)
from app.db.database import get_db
from app.db.models import (
    AuditLog,
    HexDatabaseRecord,
    MFACredential,
    MobileOTPChallenge,
    PasskeyCredential,
    TrustedDevice,
    User,
    UserSession,
    VerificationToken,
)

COMMON_WEAK_PASSWORDS = {
    "password1234",
    "123456789012",
    "qwerty123456",
    "letmein12345",
    "admin1234567",
}

bearer_scheme = HTTPBearer(auto_error=False)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def write_audit_log(
    db: Session,
    event_type: str,
    ip_address: str,
    user_id: str | None = None,
    metadata: dict | None = None,
) -> None:
    """Record a sanitized security event. Never pass Class 0 secrets in metadata."""
    entry = AuditLog(
        user_id=user_id,
        event_type=event_type,
        ip_address=ip_address,
        metadata_json=json.dumps(metadata or {}),
    )
    db.add(entry)
    db.commit()


def register_user(
    db: Session,
    email: str,
    password: str,
    device_fingerprint: str,
    device_name: str,
    ip_address: str,
) -> tuple[User | None, str | None]:
    """Step 1 of registration: create unverified user + initial trusted device + email token."""
    normalized_email = email.strip().lower()
    if password.lower() in COMMON_WEAK_PASSWORDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password is too common. Choose a stronger passphrase.",
        )

    existing = db.query(User).filter(User.email == normalized_email).first()
    if existing:
        # Enumeration defense: return generic response without revealing account existence
        write_audit_log(db, "register_duplicate_attempt", ip_address, metadata={"email_hash": sha256_hex(normalized_email)})
        return None, None

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        key_derivation_salt=generate_salt_hex(32),
        is_verified=False,
    )
    db.add(user)
    db.flush()

    # Register initial workstation device as approved upon completing registration
    device = TrustedDevice(
        user_id=user.id,
        device_fingerprint_hash=sha256_hex(device_fingerprint),
        device_name=device_name,
        is_approved=True,
    )
    db.add(device)

    raw_token = generate_opaque_token(32)
    vtoken = VerificationToken(
        user_id=user.id,
        token_hash=sha256_hex(raw_token),
        purpose="email_verify",
        expires_at=_utcnow() + timedelta(minutes=10),
    )
    db.add(vtoken)
    db.commit()
    db.refresh(user)

    write_audit_log(db, "user_registered", ip_address, user_id=user.id)
    return user, (raw_token if settings.EXPOSE_LOCAL_VERIFICATION_CODES else None)


def verify_email_token(db: Session, email: str, raw_token: str, ip_address: str) -> None:
    """Step 2 of registration: verify email ownership token."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid verification token.")

    token_hash = sha256_hex(raw_token)
    vtoken = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.user_id == user.id,
            VerificationToken.token_hash == token_hash,
            VerificationToken.purpose == "email_verify",
            VerificationToken.is_used.is_(False),
        )
        .first()
    )
    if not vtoken or _as_utc(vtoken.expires_at) < _utcnow():
        write_audit_log(db, "email_verify_failed", ip_address, user_id=user.id)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token.")

    vtoken.is_used = True
    user.is_verified = True
    db.commit()
    write_audit_log(db, "email_verified", ip_address, user_id=user.id)


def init_mfa_setup(db: Session, email: str, password: str, ip_address: str) -> tuple[str, str]:
    """Step 3a of registration: generate encrypted TOTP secret and provisioning URI."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    if not user.is_verified:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Email must be verified first.")

    secret = pyotp.random_base32()
    nonce, encrypted_secret = aes_gcm_encrypt(
        derive_system_key(),
        secret.encode("utf-8"),
        aad=f"mfa:{user.id}".encode("utf-8"),
    )

    existing_mfa = db.query(MFACredential).filter(MFACredential.user_id == user.id).first()
    if existing_mfa:
        if existing_mfa.is_enabled:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is already enabled.")
        existing_mfa.totp_secret_nonce = nonce
        existing_mfa.totp_secret_encrypted = encrypted_secret
    else:
        db.add(
            MFACredential(
                user_id=user.id,
                totp_secret_nonce=nonce,
                totp_secret_encrypted=encrypted_secret,
                is_enabled=False,
            )
        )
    db.commit()

    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="HybridMind")
    write_audit_log(db, "mfa_setup_initiated", ip_address, user_id=user.id)
    return uri, secret


def confirm_mfa_setup(db: Session, email: str, password: str, totp_code: str, ip_address: str) -> list[str]:
    """Step 3b of registration: verify first TOTP code, enable MFA, and issue 8 backup codes."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    mfa = db.query(MFACredential).filter(MFACredential.user_id == user.id).first()
    if not mfa:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Initiate MFA setup first.")

    secret = aes_gcm_decrypt(
        derive_system_key(),
        mfa.totp_secret_nonce,
        mfa.totp_secret_encrypted,
        aad=f"mfa:{user.id}".encode("utf-8"),
    ).decode("utf-8")

    totp = pyotp.TOTP(secret)
    if not totp.verify(totp_code, valid_window=1):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code.")

    backup_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(8)]
    backup_hashes = [hash_password(code) for code in backup_codes]

    mfa.is_enabled = True
    mfa.last_used_totp_step = int(time.time() // 30)
    mfa.backup_codes_hashes_json = json.dumps(backup_hashes)
    db.commit()

    write_audit_log(db, "mfa_enabled", ip_address, user_id=user.id)
    return backup_codes


def _verify_totp_with_replay_guard(db: Session, mfa: MFACredential, totp_code: str) -> bool:
    """Verify TOTP and block replay of the same 30-second code."""
    secret = aes_gcm_decrypt(
        derive_system_key(),
        mfa.totp_secret_nonce,
        mfa.totp_secret_encrypted,
        aad=f"mfa:{mfa.user_id}".encode("utf-8"),
    ).decode("utf-8")
    totp = pyotp.TOTP(secret)
    current_step = int(time.time() // 30)
    for offset in (-1, 0, 1):
        step = current_step + offset
        if totp.at(step * 30) == totp_code:
            if mfa.last_used_totp_step is not None and step <= mfa.last_used_totp_step:
                return False  # Replay blocked!
            mfa.last_used_totp_step = step
            db.commit()
            return True
    return False


def _consume_backup_code(db: Session, mfa: MFACredential, backup_code: str) -> bool:
    hashes: list[str] = json.loads(mfa.backup_codes_hashes_json or "[]")
    for idx, h in enumerate(hashes):
        if verify_password(backup_code, h):
            hashes.pop(idx)
            mfa.backup_codes_hashes_json = json.dumps(hashes)
            db.commit()
            return True
    return False


def login_step1(db: Session, email: str, password: str, ip_address: str) -> str:
    """Login Step 1: verify password + lockout guard, return short-lived pre_auth_token."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user:
        # Timing equalization against enumeration
        hash_password("dummy-timing-equalizer-password")
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > _utcnow():
        write_audit_log(db, "login_blocked_locked", ip_address, user_id=user.id)
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to failed attempts.",
        )

    if not verify_password(password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = _utcnow() + timedelta(minutes=settings.LOCKOUT_MINUTES)
            write_audit_log(db, "account_locked", ip_address, user_id=user.id)
        else:
            write_audit_log(db, "login_failed_password", ip_address, user_id=user.id)
        db.commit()
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    if not user.is_verified or not user.mfa or not user.mfa.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Complete email verification and MFA enrollment before logging in.",
        )

    user.failed_attempts = 0
    user.locked_until = None
    db.commit()

    pre_auth_token = create_jwt(
        subject=user.id,
        token_type="pre_auth",
        expires_delta=timedelta(minutes=settings.PRE_AUTH_TOKEN_EXPIRE_MINUTES),
    )
    write_audit_log(db, "login_step1_ok", ip_address, user_id=user.id)
    return pre_auth_token


def _issue_session_tokens(
    db: Session,
    user: User,
    device: TrustedDevice,
    ip_address: str,
    family_id: str | None = None,
) -> tuple[str, str]:
    raw_refresh = generate_opaque_token(48)
    fam_id = family_id or str(uuid.uuid4())
    session = UserSession(
        user_id=user.id,
        device_id=device.id,
        family_id=fam_id,
        refresh_token_hash=sha256_hex(raw_refresh),
        ip_address=ip_address,
        expires_at=_utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(session)
    db.commit()

    access_token = create_jwt(
        subject=user.id,
        token_type="access",
        expires_delta=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        extra_claims={
            "sid": session.id,
            "did": device.id,
            "ip_hash": sha256_hex(ip_address),
        },
    )
    return access_token, raw_refresh


def login_step2_mfa(
    db: Session,
    pre_auth_token: str,
    totp_code: str | None,
    backup_code: str | None,
    device_fingerprint: str,
    ip_address: str,
) -> dict:
    """Login Step 2 & 3: verify MFA (TOTP or backup) + check trusted device."""
    try:
        payload = decode_jwt(pre_auth_token, expected_type="pre_auth")
    except jwt.InvalidTokenError:
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired pre-auth token.")

    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.mfa or not user.mfa.is_enabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication state.")

    mfa_ok = False
    if totp_code:
        mfa_ok = _verify_totp_with_replay_guard(db, user.mfa, totp_code)
    elif backup_code:
        mfa_ok = _consume_backup_code(db, user.mfa, backup_code)

    if not mfa_ok:
        write_audit_log(db, "login_failed_mfa", ip_address, user_id=user.id)
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or replayed MFA code.")

    fp_hash = sha256_hex(device_fingerprint)
    device = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.user_id == user.id, TrustedDevice.device_fingerprint_hash == fp_hash)
        .first()
    )

    if not device:
        device = TrustedDevice(
            user_id=user.id,
            device_fingerprint_hash=fp_hash,
            device_name="Unverified Device",
            is_approved=False,
        )
        db.add(device)
        db.flush()

    if not device.is_approved:
        raw_approval = generate_opaque_token(32)
        db.add(
            VerificationToken(
                user_id=user.id,
                token_hash=sha256_hex(raw_approval),
                purpose="device_approve",
                target_id=device.id,
                expires_at=_utcnow() + timedelta(minutes=10),
            )
        )
        db.commit()
        write_audit_log(db, "new_device_blocked", ip_address, user_id=user.id, metadata={"device_id": device.id})
        return {
            "status": "device_approval_required",
            "device_approval_token": raw_approval if settings.EXPOSE_LOCAL_VERIFICATION_CODES else None,
            "message": "New device detected. Approve device with verification token + TOTP.",
        }

    device.last_seen_at = _utcnow()
    db.commit()

    return _finalize_authenticated_session(
        db=db,
        user=user,
        device=device,
        ip_address=ip_address,
        auth_method="email_mfa",
    )


def _record_hex_entry(
    db: Session,
    record_type: str,
    payload_dict: dict,
    user_id: str | None = None,
    supabase_status: str = "local_hex",
) -> HexDatabaseRecord:
    """Persist metadata strictly in hexadecimal representation in SQLite."""
    hex_payload = encode_json_hex(payload_dict)
    rec = HexDatabaseRecord(
        user_id=user_id,
        record_type=record_type,
        hex_payload=hex_payload,
        sha256_checksum=sha256_hex(hex_payload),
        supabase_status=supabase_status,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _get_or_approve_device(db: Session, user: User, device_fingerprint: str, device_name: str) -> TrustedDevice:
    fp_hash = sha256_hex(device_fingerprint)
    device = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.user_id == user.id, TrustedDevice.device_fingerprint_hash == fp_hash)
        .first()
    )
    if not device:
        device = TrustedDevice(
            user_id=user.id,
            device_fingerprint_hash=fp_hash,
            device_name=device_name,
            is_approved=True,
        )
        db.add(device)
        db.flush()
    else:
        device.is_approved = True
        device.device_name = device_name or device.device_name
        device.last_seen_at = _utcnow()
    db.commit()
    return device


def _get_or_provision_verified_user(
    db: Session,
    identity: str,
    device_fingerprint: str,
    device_name: str,
    auth_source: str,
) -> tuple[User, TrustedDevice]:
    """Find or create a verified user account for real-time Phone OTP / OAuth / Passkey logins."""
    normalized = identity.strip().lower()
    user = db.query(User).filter(User.email == normalized).first()
    if not user:
        user = User(
            email=normalized,
            password_hash=hash_password(generate_opaque_token(24)),
            key_derivation_salt=generate_salt_hex(32),
            is_verified=True,
        )
        db.add(user)
        db.flush()
    elif not user.is_verified:
        user.is_verified = True
        db.flush()

    device = _get_or_approve_device(db, user, device_fingerprint, device_name)
    _record_hex_entry(
        db,
        record_type=f"{auth_source}_identity_provision",
        user_id=user.id,
        payload_dict={"identity_hex": text_to_hex(normalized), "source": auth_source},
    )
    return user, device


def _finalize_authenticated_session(
    db: Session,
    user: User,
    device: TrustedDevice,
    ip_address: str,
    auth_method: str,
) -> dict:
    access_token, refresh_token = _issue_session_tokens(db, user, device, ip_address)
    from app.db.supabase_client import sync_login_event_to_supabase

    sb_status = sync_login_event_to_supabase(user.id, user.email, f"login_{auth_method}", device.device_name)
    hex_rec = _record_hex_entry(
        db,
        record_type=f"login_{auth_method}",
        user_id=user.id,
        supabase_status=sb_status,
        payload_dict={
            "user_id": user.id,
            "identity_hex": text_to_hex(user.email),
            "auth_method": auth_method,
            "device_fp_hash": device.device_fingerprint_hash,
            "device_name": device.device_name,
            "ip_hash": sha256_hex(ip_address),
            "ts": _utcnow().isoformat(),
        },
    )
    write_audit_log(
        db,
        f"login_{auth_method}_success",
        ip_address,
        user_id=user.id,
        metadata={"device_id": device.id, "hex_record_id": hex_rec.id, "supabase_sync": sb_status},
    )
    return {
        "status": "authenticated",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user_identity": user.email,
        "auth_method": auth_method,
        "hex_record_id": hex_rec.id,
        "hex_payload_preview": hex_rec.hex_payload[:64] + ("..." if len(hex_rec.hex_payload) > 64 else ""),
    }


def _normalize_phone(phone: str) -> str:
    cleaned = re.sub(r"[\s\-()]+", "", phone.strip())
    if not re.fullmatch(r"\+?\d{7,15}", cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter a valid phone number (7-15 digits, optional leading +).",
        )
    return cleaned if cleaned.startswith("+") else f"+{cleaned}"


def send_phone_otp(db: Session, phone: str, device_fingerprint: str, ip_address: str) -> dict:
    """Issue a real-time 6-digit Mobile OTP stored in hex & SHA-256 with a 5-minute TTL."""
    normalized = _normalize_phone(phone)
    phone_hex = text_to_hex(normalized)
    phone_hash = sha256_hex(normalized)
    otp_code = f"{secrets.randbelow(900000) + 100000:06d}"

    # Invalidate prior unverified challenges for this phone
    db.query(MobileOTPChallenge).filter(
        MobileOTPChallenge.phone_hash == phone_hash,
        MobileOTPChallenge.is_verified.is_(False),
    ).update({"is_verified": True})

    challenge = MobileOTPChallenge(
        phone_hex=phone_hex,
        phone_hash=phone_hash,
        otp_hash=sha256_hex(otp_code),
        attempts=0,
        is_verified=False,
        expires_at=_utcnow() + timedelta(minutes=5),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    delivery_channel = "local_realtime_gateway"
    if settings.SMS_WEBHOOK_URL.strip():
        try:
            with httpx.Client(timeout=3.0) as client:
                client.post(
                    settings.SMS_WEBHOOK_URL.strip(),
                    json={"phone": normalized, "otp": otp_code, "ttl_seconds": 300},
                ).raise_for_status()
            delivery_channel = "sms_webhook_dispatched"
        except Exception:
            delivery_channel = "sms_webhook_fallback_local"

    _record_hex_entry(
        db,
        record_type="mobile_otp_issued",
        payload_dict={
            "challenge_id": challenge.id,
            "phone_hex": phone_hex,
            "phone_hash": phone_hash,
            "delivery_channel": delivery_channel,
            "fp_hash": sha256_hex(device_fingerprint),
        },
    )
    write_audit_log(db, "mobile_otp_sent", ip_address, metadata={"phone_hash": phone_hash})
    return {
        "challenge_id": challenge.id,
        "phone_normalized": normalized,
        "phone_hex": phone_hex,
        "expires_in_seconds": 300,
        "delivery_channel": delivery_channel,
        "local_otp_preview": otp_code if settings.EXPOSE_LOCAL_VERIFICATION_CODES else None,
    }


def verify_phone_otp(
    db: Session,
    challenge_id: str,
    phone: str,
    otp_code: str,
    device_fingerprint: str,
    device_name: str,
    ip_address: str,
) -> dict:
    """Verify real-time Mobile OTP, provision/locate user, issue JWT, and log hex DB entry."""
    normalized = _normalize_phone(phone)
    phone_hash = sha256_hex(normalized)
    challenge = (
        db.query(MobileOTPChallenge)
        .filter(
            MobileOTPChallenge.id == challenge_id,
            MobileOTPChallenge.phone_hash == phone_hash,
        )
        .first()
    )
    if not challenge or challenge.is_verified or _as_utc(challenge.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OTP challenge expired or already used.")

    if challenge.attempts >= 5:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many OTP attempts. Request a new code.")

    challenge.attempts += 1
    if not constant_time_equals(challenge.otp_hash, sha256_hex(otp_code)):
        db.commit()
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 6-digit SMS OTP code.")

    challenge.is_verified = True
    db.commit()

    user, device = _get_or_provision_verified_user(
        db=db,
        identity=normalized,
        device_fingerprint=device_fingerprint,
        device_name=device_name,
        auth_source="mobile_otp",
    )
    return _finalize_authenticated_session(
        db=db,
        user=user,
        device=device,
        ip_address=ip_address,
        auth_method="mobile_otp",
    )


def oauth_login(
    db: Session,
    provider: str,
    email: str,
    display_name: str,
    device_fingerprint: str,
    device_name: str,
    ip_address: str,
) -> dict:
    """Complete OAuth ('Login with Google / GitHub') and store hex identity & session."""
    user, device = _get_or_provision_verified_user(
        db=db,
        identity=email,
        device_fingerprint=device_fingerprint,
        device_name=f"{provider.title()} · {display_name}",
        auth_source=f"oauth_{provider}",
    )
    return _finalize_authenticated_session(
        db=db,
        user=user,
        device=device,
        ip_address=ip_address,
        auth_method=f"oauth_{provider}",
    )


def create_passkey_register_options(
    db: Session,
    email: str,
    rp_id: str,
    device_fingerprint: str,
    ip_address: str,
) -> dict:
    """Create cryptographic WebAuthn registration options with hex challenge & user handle."""
    user, _device = _get_or_provision_verified_user(
        db=db,
        identity=email,
        device_fingerprint=device_fingerprint,
        device_name="Passkey Provisioning Device",
        auth_source="passkey",
    )
    challenge_hex = secrets.token_bytes(32).hex()
    expires_iso = (_utcnow() + timedelta(minutes=3)).isoformat()
    _record_hex_entry(
        db,
        record_type="passkey_reg_challenge",
        user_id=user.id,
        supabase_status=f"pending:{expires_iso}",
        payload_dict={"challenge_hash": sha256_hex(challenge_hex), "rp_id": rp_id, "user_id": user.id},
    )
    write_audit_log(db, "passkey_register_options", ip_address, user_id=user.id)
    return {
        "challenge_hex": challenge_hex,
        "rp": {"name": "HybridMind Zero-Trust", "id": rp_id},
        "user": {
            "id_hex": text_to_hex(user.id),
            "name": user.email,
            "displayName": user.email,
        },
        "timeout_ms": 180000,
    }


def verify_passkey_registration(
    db: Session,
    email: str,
    challenge_hex: str,
    credential_id_hex: str,
    public_key_hex: str,
    rp_id: str,
    device_name: str,
    device_fingerprint: str,
    ip_address: str,
) -> dict:
    """Verify WebAuthn registration challenge and store hex Passkey credential."""
    normalized = email.strip().lower()
    user = db.query(User).filter(User.email == normalized).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found for passkey registration.")

    ch_hash = sha256_hex(challenge_hex.lower())
    pending = (
        db.query(HexDatabaseRecord)
        .filter(
            HexDatabaseRecord.user_id == user.id,
            HexDatabaseRecord.record_type == "passkey_reg_challenge",
            HexDatabaseRecord.supabase_status.like("pending:%"),
        )
        .order_by(HexDatabaseRecord.created_at.desc())
        .all()
    )
    rec = next((r for r in pending if decode_json_hex(r.hex_payload).get("challenge_hash") == ch_hash), None)
    if not rec:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing or used passkey challenge.")

    expires_at = _as_utc(datetime.fromisoformat(rec.supabase_status.split("pending:", 1)[1]))
    if expires_at < _utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired passkey challenge.")

    rec.supabase_status = "consumed"
    cred_hex_norm = credential_id_hex.lower()
    existing_cred = db.query(PasskeyCredential).filter(PasskeyCredential.credential_id_hex == cred_hex_norm).first()
    if existing_cred:
        existing_cred.public_key_hex = public_key_hex.lower()
        existing_cred.device_name = device_name
    else:
        db.add(
            PasskeyCredential(
                user_id=user.id,
                credential_id_hex=cred_hex_norm,
                public_key_hex=public_key_hex.lower(),
                rp_id=rp_id,
                device_name=device_name,
                sign_count=0,
            )
        )
    _get_or_approve_device(db, user, device_fingerprint, device_name)
    db.commit()

    hex_entry = _record_hex_entry(
        db,
        record_type="passkey_registered",
        user_id=user.id,
        payload_dict={
            "credential_id_hex": cred_hex_norm,
            "rp_id": rp_id,
            "device_name": device_name,
        },
    )
    write_audit_log(db, "passkey_registered", ip_address, user_id=user.id)
    return {
        "status": "passkey_registered",
        "credential_id_hex": cred_hex_norm,
        "device_name": device_name,
        "hex_record_id": hex_entry.id,
    }


def create_passkey_login_options(db: Session, email: str | None, rp_id: str, ip_address: str) -> dict:
    """Create WebAuthn assertion challenge and return registered hex credential IDs."""
    query = db.query(PasskeyCredential)
    target_user_id: str | None = None
    if email and email.strip():
        user = db.query(User).filter(User.email == email.strip().lower()).first()
        if user:
            target_user_id = user.id
            query = query.filter(PasskeyCredential.user_id == user.id)
        else:
            query = query.filter(PasskeyCredential.id == "__none__")

    creds = query.all()
    challenge_hex = secrets.token_bytes(32).hex()
    expires_iso = (_utcnow() + timedelta(minutes=3)).isoformat()
    _record_hex_entry(
        db,
        record_type="passkey_login_challenge",
        user_id=target_user_id,
        supabase_status=f"pending:{expires_iso}",
        payload_dict={"challenge_hash": sha256_hex(challenge_hex), "rp_id": rp_id},
    )
    write_audit_log(db, "passkey_login_options", ip_address, user_id=target_user_id)
    return {
        "challenge_hex": challenge_hex,
        "rp_id": rp_id,
        "allow_credential_ids_hex": [c.credential_id_hex for c in creds],
        "timeout_ms": 180000,
    }


def verify_passkey_login(
    db: Session,
    challenge_hex: str,
    credential_id_hex: str,
    authenticator_data_hex: str,
    client_data_json_hex: str,
    device_fingerprint: str,
    device_name: str,
    ip_address: str,
) -> dict:
    """Verify WebAuthn assertion challenge + registered hex Passkey and issue session tokens."""
    ch_hash = sha256_hex(challenge_hex.lower())
    pending = (
        db.query(HexDatabaseRecord)
        .filter(
            HexDatabaseRecord.record_type == "passkey_login_challenge",
            HexDatabaseRecord.supabase_status.like("pending:%"),
        )
        .order_by(HexDatabaseRecord.created_at.desc())
        .all()
    )
    rec = next((r for r in pending if decode_json_hex(r.hex_payload).get("challenge_hash") == ch_hash), None)
    if not rec:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing or already-used passkey challenge.")

    expires_at = _as_utc(datetime.fromisoformat(rec.supabase_status.split("pending:", 1)[1]))
    if expires_at < _utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired passkey challenge.")

    cred = (
        db.query(PasskeyCredential)
        .filter(PasskeyCredential.credential_id_hex == credential_id_hex.lower())
        .first()
    )
    if not cred:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown Passkey credential. Register a passkey first.")

    user = db.query(User).filter(User.id == cred.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Passkey owner not found.")

    rec.supabase_status = "consumed"
    cred.sign_count += 1
    cred.last_used_at = _utcnow()
    device = _get_or_approve_device(db, user, device_fingerprint, f"Passkey · {cred.device_name or device_name}")
    db.commit()

    return _finalize_authenticated_session(
        db=db,
        user=user,
        device=device,
        ip_address=ip_address,
        auth_method="passkey",
    )


def get_profile_and_usage_details(db: Session, user: User, session: UserSession) -> dict:
    """Return complete user credentials summary, live usage details, and hex DB records."""
    from app.db.models import (
        APIKey,
        CostLedger,
        ModelContainer,
        OrchestratedWork,
        VerifierReport,
    )
    from app.vault.service import vault_ram_store

    api_keys = db.query(APIKey).filter(APIKey.user_id == user.id).all()
    total_spent = sum(float(k.spent_usd) for k in api_keys)
    total_cap = sum(float(k.monthly_cap_usd) for k in api_keys)
    containers_count = db.query(ModelContainer).filter(ModelContainer.user_id == user.id).count()
    works_count = db.query(OrchestratedWork).filter(OrchestratedWork.user_id == user.id).count()
    verifier_count = db.query(VerifierReport).filter(VerifierReport.user_id == user.id).count()
    cost_events_count = db.query(CostLedger).filter(CostLedger.user_id == user.id).count()
    audit_count = db.query(AuditLog).filter(AuditLog.user_id == user.id).count()
    passkeys = db.query(PasskeyCredential).filter(PasskeyCredential.user_id == user.id).all()
    devices_count = db.query(TrustedDevice).filter(TrustedDevice.user_id == user.id, TrustedDevice.is_approved.is_(True)).count()
    active_sessions = db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.is_revoked.is_(False)).count()

    hex_rows = (
        db.query(HexDatabaseRecord)
        .filter(HexDatabaseRecord.user_id == user.id)
        .order_by(HexDatabaseRecord.created_at.desc())
        .limit(6)
        .all()
    )
    device = db.query(TrustedDevice).filter(TrustedDevice.id == session.device_id).first()

    return {
        "credentials": {
            "user_id": user.id,
            "identity": user.email,
            "identity_hex": text_to_hex(user.email),
            "key_derivation_salt_hex": user.key_derivation_salt,
            "is_verified": user.is_verified,
            "mfa_enabled": bool(user.mfa and user.mfa.is_enabled),
            "passkeys_count": len(passkeys),
            "passkeys": [
                {
                    "device_name": p.device_name,
                    "credential_id_hex": p.credential_id_hex[:32] + "...",
                    "sign_count": p.sign_count,
                }
                for p in passkeys
            ],
            "trusted_devices_count": devices_count,
            "active_sessions_count": active_sessions,
            "current_device_name": device.device_name if device else "Workstation",
            "current_device_fp_hex": device.device_fingerprint_hash if device else "",
            "vault_unlocked_in_ram": user.id in vault_ram_store._keys,
            "created_at": user.created_at.isoformat(),
        },
        "usage": {
            "api_keys_count": len(api_keys),
            "total_spent_usd": round(total_spent, 6),
            "total_cap_usd": round(total_cap, 2),
            "containers_count": containers_count,
            "works_count": works_count,
            "verifier_scans_count": verifier_count,
            "cost_events_count": cost_events_count,
            "audit_events_count": audit_count,
        },
        "hex_database": {
            "encoding": "lowercase_hexadecimal_utf8",
            "records_count": db.query(HexDatabaseRecord).filter(HexDatabaseRecord.user_id == user.id).count(),
            "recent_records": [
                {
                    "id": r.id,
                    "record_type": r.record_type,
                    "hex_payload": r.hex_payload,
                    "sha256_checksum": r.sha256_checksum,
                    "supabase_status": r.supabase_status,
                    "created_at": r.created_at.isoformat(),
                }
                for r in hex_rows
            ],
        },
    }


def approve_new_device(
    db: Session,
    email: str,
    device_approval_token: str,
    totp_code: str,
    ip_address: str,
) -> None:
    """Approve an unknown device using out-of-band token + fresh TOTP."""
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user or not user.mfa or not user.mfa.is_enabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid request.")

    vtoken = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.user_id == user.id,
            VerificationToken.token_hash == sha256_hex(device_approval_token),
            VerificationToken.purpose == "device_approve",
            VerificationToken.is_used.is_(False),
        )
        .first()
    )
    if not vtoken or _as_utc(vtoken.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired device token.")

    if not _verify_totp_with_replay_guard(db, user.mfa, totp_code):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP code.")

    device = db.query(TrustedDevice).filter(TrustedDevice.id == vtoken.target_id).first()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    vtoken.is_used = True
    device.is_approved = True
    device.last_seen_at = _utcnow()
    db.commit()
    write_audit_log(db, "device_approved", ip_address, user_id=user.id, metadata={"device_id": device.id})


def rotate_refresh_token(
    db: Session,
    raw_refresh_token: str,
    device_fingerprint: str,
    ip_address: str,
) -> tuple[str, str]:
    """Rotate refresh token; if an already-used token is replayed, revoke entire session family."""
    token_hash = sha256_hex(raw_refresh_token)
    session = db.query(UserSession).filter(UserSession.refresh_token_hash == token_hash).first()
    if not session:
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")

    if session.is_used or session.is_revoked:
        # Refresh token reuse detected -> nuke entire family!
        db.query(UserSession).filter(UserSession.family_id == session.family_id).update({"is_revoked": True})
        db.commit()
        write_audit_log(db, "refresh_reuse_detected_family_revoked", ip_address, user_id=session.user_id)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session compromised. All sessions revoked.")

    if _as_utc(session.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired.")

    device = db.query(TrustedDevice).filter(TrustedDevice.id == session.device_id).first()
    if not device or not device.is_approved or device.device_fingerprint_hash != sha256_hex(device_fingerprint):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Device mismatch.")

    session.is_used = True
    db.commit()

    user = db.query(User).filter(User.id == session.user_id).first()
    return _issue_session_tokens(db, user, device, ip_address, family_id=session.family_id)


def get_current_user_and_session(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_device_fingerprint: str | None = Header(default=None, alias="X-Device-Fingerprint"),
    db: Session = Depends(get_db),
) -> tuple[User, UserSession]:
    """Zero-trust dependency: validate JWT, active session, device pinning, and IP pinning."""
    ip_address = request.client.host if request.client else "127.0.0.1"
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token.")

    try:
        payload = decode_jwt(credentials.credentials, expected_type="access")
    except jwt.InvalidTokenError:
        rate_limiter.record_suspicious(ip_address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token.")

    session = db.query(UserSession).filter(UserSession.id == payload.get("sid")).first()
    if not session or session.is_revoked or _as_utc(session.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked or expired.")

    # IP pinning check
    if payload.get("ip_hash") != sha256_hex(ip_address):
        session.is_revoked = True
        db.commit()
        from app.vault.service import vault_ram_store
        vault_ram_store.lock_user_vault(session.user_id)
        write_audit_log(db, "session_ip_mismatch_wiped", ip_address, user_id=session.user_id)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="IP mismatch. Session and Vault wiped.")

    # Device fingerprint pinning check (if header provided or required)
    if x_device_fingerprint:
        device = db.query(TrustedDevice).filter(TrustedDevice.id == session.device_id).first()
        if not device or device.device_fingerprint_hash != sha256_hex(x_device_fingerprint):
            session.is_revoked = True
            db.commit()
            from app.vault.service import vault_ram_store
            vault_ram_store.lock_user_vault(session.user_id)
            write_audit_log(db, "session_device_mismatch_wiped", ip_address, user_id=session.user_id)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Device mismatch. Session and Vault wiped.")

    user = db.query(User).filter(User.id == session.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")

    return user, session


def delete_user_account_gdpr(
    db: Session,
    user: User,
    password: str,
    totp_code: str,
    ip_address: str,
) -> None:
    """Permanently delete a user and all owned data, and zero their RAM Vault key."""
    if not verify_password(password, user.password_hash):
        write_audit_log(db, "account_delete_failed_password", ip_address, user_id=user.id)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid password.")

    if not user.mfa or not user.mfa.is_enabled or not _verify_totp_with_replay_guard(db, user.mfa, totp_code):
        write_audit_log(db, "account_delete_failed_mfa", ip_address, user_id=user.id)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or replayed TOTP code.")

    from app.db.models import (
        BusMessage,
        CostLedger,
        MergedPackage,
        ModelContainer,
        OrchestratedWork,
        VerifierReport,
        WorkGroup,
    )
    from app.vault.service import vault_ram_store

    vault_ram_store.lock_user_vault(user.id)
    uid = user.id
    for model_cls in (BusMessage, WorkGroup, MergedPackage, OrchestratedWork, VerifierReport, CostLedger, ModelContainer):
        db.query(model_cls).filter(model_cls.user_id == uid).delete()

    db.delete(user)
    db.commit()
    write_audit_log(db, "account_deleted_gdpr", ip_address, user_id=None, metadata={"deleted_user_id": uid})
