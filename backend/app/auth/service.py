"""Phase 1 Multi-Step Authentication Service."""

from datetime import datetime, timedelta, timezone
import json
import secrets
import time
import uuid

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
import pyotp
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rate_limit import rate_limiter
from app.core.security import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    create_jwt,
    decode_jwt,
    derive_system_key,
    generate_opaque_token,
    generate_salt_hex,
    hash_password,
    sha256_hex,
    verify_password,
)
from app.db.database import get_db
from app.db.models import (
    AuditLog,
    MFACredential,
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

    access_token, refresh_token = _issue_session_tokens(db, user, device, ip_address)
    from app.db.supabase_client import sync_login_event_to_supabase
    sb_status = sync_login_event_to_supabase(user.id, user.email, "login_success", device.device_name)
    write_audit_log(
        db,
        "login_success",
        ip_address,
        user_id=user.id,
        metadata={"device_id": device.id, "supabase_sync": sb_status},
    )
    return {
        "status": "authenticated",
        "access_token": access_token,
        "refresh_token": refresh_token,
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
