"""FastAPI router for Phase 1 Multi-Step Authentication."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import schemas, service
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession

router = APIRouter(prefix="/auth", tags=["Phase 1: Multi-Step Auth"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


@router.post("/register", response_model=schemas.RegisterResponse)
def register(payload: schemas.RegisterRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    user, local_token = service.register_user(
        db=db,
        email=payload.email,
        password=payload.password,
        device_fingerprint=payload.device_fingerprint,
        device_name=payload.device_name,
        ip_address=ip,
    )
    return schemas.RegisterResponse(
        message="If the email is eligible, a verification token has been issued.",
        user_id=user.id if user else None,
        local_verification_token=local_token,
    )


@router.post("/verify-email")
def verify_email(payload: schemas.VerifyEmailRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    service.verify_email_token(db, payload.email, payload.token, ip)
    return {"message": "Email verified. Proceed to mandatory MFA setup."}


@router.post("/mfa/setup", response_model=schemas.MFASetupInitResponse)
def mfa_setup_init(payload: schemas.MFASetupInitRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    uri, secret = service.init_mfa_setup(db, payload.email, payload.password, ip)
    return schemas.MFASetupInitResponse(provisioning_uri=uri, totp_secret_for_setup=secret)


@router.post("/mfa/confirm", response_model=schemas.MFAConfirmResponse)
def mfa_setup_confirm(payload: schemas.MFAConfirmRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    backup_codes = service.confirm_mfa_setup(db, payload.email, payload.password, payload.totp_code, ip)
    return schemas.MFAConfirmResponse(message="MFA enabled successfully.", backup_codes=backup_codes)


@router.post("/login/step1", response_model=schemas.LoginStep1Response)
def login_step1(payload: schemas.LoginStep1Request, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    pre_auth = service.login_step1(db, payload.email, payload.password, ip)
    return schemas.LoginStep1Response(pre_auth_token=pre_auth)


@router.post("/login/step2-mfa", response_model=schemas.AuthTokensResponse)
def login_step2_mfa(payload: schemas.LoginStep2MFARequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    result = service.login_step2_mfa(
        db=db,
        pre_auth_token=payload.pre_auth_token,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
        device_fingerprint=payload.device_fingerprint,
        ip_address=ip,
    )
    return schemas.AuthTokensResponse(**result)


@router.post("/device/approve")
def approve_device(payload: schemas.ApproveDeviceRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    service.approve_new_device(db, payload.email, payload.device_approval_token, payload.totp_code, ip)
    return {"message": "Device approved. You may now log in from this device."}


@router.post("/refresh", response_model=schemas.AuthTokensResponse)
def refresh_tokens(payload: schemas.RefreshRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    rate_limiter.check("auth", ip)
    access_token, refresh_token = service.rotate_refresh_token(
        db, payload.refresh_token, payload.device_fingerprint, ip
    )
    return schemas.AuthTokensResponse(
        status="authenticated",
        access_token=access_token,
        refresh_token=refresh_token,
    )


@router.post("/logout")
def logout(
    request: Request,
    auth: tuple[User, UserSession] = Depends(service.get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, session = auth
    session.is_revoked = True
    db.commit()
    from app.vault.service import vault_ram_store
    vault_ram_store.lock_user_vault(user.id)
    service.write_audit_log(db, "logout", _client_ip(request), user_id=user.id)
    return {"message": "Logged out and Vault locked."}


@router.delete("/account")
def delete_account(
    payload: schemas.DeleteAccountRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(service.get_current_user_and_session),
    db: Session = Depends(get_db),
):
    """GDPR / User Sovereignty: permanently delete account and all associated data."""
    user, _ = auth
    rate_limiter.check("auth", _client_ip(request))
    service.delete_user_account_gdpr(db, user, payload.password, payload.totp_code, _client_ip(request))
    return {"message": "Account and all associated data permanently deleted."}
