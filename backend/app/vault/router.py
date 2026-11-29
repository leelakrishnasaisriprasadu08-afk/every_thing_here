"""FastAPI router for Phase 2 Encrypted API Key Vault."""

from fastapi import APIRouter, Depends, Header, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession
from app.vault import schemas, service

router = APIRouter(prefix="/vault", tags=["Phase 2: API Key Vault"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


@router.post("/unlock")
def unlock_vault(
    payload: schemas.VaultUnlockRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    service.unlock_vault(db, user, payload.password, _client_ip(request))
    return {"message": "Vault unlocked in RAM."}


@router.post("/lock")
def lock_vault(
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
):
    user, _ = auth
    service.vault_ram_store.lock_user_vault(user.id)
    return {"message": "Vault locked and RAM key zeroed."}


@router.post("/keys", response_model=schemas.APIKeyMaskedResponse)
def add_key(
    payload: schemas.AddAPIKeyRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    record = service.add_api_key(
        db=db,
        user=user,
        provider=payload.provider,
        label=payload.label,
        raw_api_key=payload.raw_api_key,
        monthly_cap_usd=payload.monthly_cap_usd,
        totp_code=payload.totp_code,
        allowed_container_ids=payload.allowed_container_ids,
        ip_address=_client_ip(request),
    )
    return schemas.APIKeyMaskedResponse(
        id=record.id,
        provider=record.provider,
        label=record.label,
        key_masked=record.key_masked,
        monthly_cap_usd=record.monthly_cap_usd,
        spent_usd=record.spent_usd,
        is_active=record.is_active,
        allowed_container_ids=[s.container_id for s in record.scopes if s.can_use],
    )


@router.get("/keys", response_model=list[schemas.APIKeyMaskedResponse])
def list_keys(
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return service.list_masked_keys(db, user)


@router.get("/cost-graph", response_model=schemas.CostGraphResponse)
def cost_graph(
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return service.get_cost_graph(db, user)


@router.post("/keys/{key_id}/rotate", response_model=schemas.APIKeyMaskedResponse)
def rotate_key(
    key_id: str,
    payload: schemas.RotateAPIKeyRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    record = service.rotate_api_key(db, user, key_id, payload.new_raw_api_key, payload.totp_code, _client_ip(request))
    return schemas.APIKeyMaskedResponse(
        id=record.id,
        provider=record.provider,
        label=record.label,
        key_masked=record.key_masked,
        monthly_cap_usd=record.monthly_cap_usd,
        spent_usd=record.spent_usd,
        is_active=record.is_active,
        allowed_container_ids=[s.container_id for s in record.scopes if s.can_use],
    )


@router.post("/keys/{key_id}/scope")
def update_scope(
    key_id: str,
    payload: schemas.ScopeUpdateRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    service.update_container_scope(
        db, user, key_id, payload.container_id, payload.can_use, payload.totp_code, _client_ip(request)
    )
    return {"message": "Container scope updated."}


@router.delete("/keys/{key_id}")
def delete_key(
    key_id: str,
    request: Request,
    x_totp_code: str = Header(..., alias="X-TOTP-Code", pattern=r"^\d{6}$"),
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    service.delete_api_key(db, user, key_id, x_totp_code, _client_ip(request))
    return {"message": "API key deleted."}


@router.post("/proxy/infer", response_model=schemas.ProxyInferResponse)
def proxy_infer(
    payload: schemas.ProxyInferRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("ai_proxy", user.id)
    result = service.jit_proxy_infer(
        db=db,
        user=user,
        api_key_id=payload.api_key_id,
        container_id=payload.container_id,
        prompt=payload.prompt,
        estimated_cost_usd=payload.estimated_cost_usd,
        ip_address=_client_ip(request),
    )
    return schemas.ProxyInferResponse(**result)
