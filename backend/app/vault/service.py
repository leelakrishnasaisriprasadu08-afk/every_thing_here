"""Phase 2 Encrypted API Key Vault & Just-In-Time API Proxy Service."""

from datetime import datetime, timedelta, timezone
import time
import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import _verify_totp_with_replay_guard, write_audit_log
from app.core.config import settings
from app.core.security import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    derive_vault_key,
    verify_password,
    zero_bytearray,
)
from app.db.models import APIKey, CostLedger, KeyContainerScope, User
from app.models_hub.adapters import execute_cloud_model_call


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _mask_key(_raw_key: str) -> str:
    """Keys are strictly backend-only and never visible to clients."""
    return "BACKEND_ONLY_HIDDEN"


def _build_aad(user_id: str, key_id: str, provider: str) -> bytes:
    return f"{user_id}:{key_id}:{provider}".encode("utf-8")


class VaultRAMStore:
    """Holds Master Vault Keys (MVK) strictly in RAM with idle auto-lock and zeroing."""

    def __init__(self) -> None:
        self._keys: dict[str, tuple[bytearray, float]] = {}

    def unlock(self, user_id: str, mvk: bytearray) -> None:
        self.lock_user_vault(user_id)
        expiry = time.monotonic() + (settings.VAULT_IDLE_TIMEOUT_MINUTES * 60)
        self._keys[user_id] = (mvk, expiry)

    def get_mvk(self, user_id: str) -> bytearray:
        entry = self._keys.get(user_id)
        if not entry:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Vault is locked. Unlock with your password first.",
            )
        mvk, expiry = entry
        if time.monotonic() > expiry:
            self.lock_user_vault(user_id)
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Vault auto-locked due to inactivity.",
            )
        # Refresh idle timer
        self._keys[user_id] = (mvk, time.monotonic() + (settings.VAULT_IDLE_TIMEOUT_MINUTES * 60))
        return mvk

    def lock_user_vault(self, user_id: str) -> None:
        entry = self._keys.pop(user_id, None)
        if entry:
            zero_bytearray(entry[0])

    def lock_all(self) -> None:
        for user_id in list(self._keys.keys()):
            self.lock_user_vault(user_id)


vault_ram_store = VaultRAMStore()


def unlock_vault(db: Session, user: User, password: str, ip_address: str) -> None:
    """Derive MVK in RAM using user's password + salt. Never stored on disk."""
    if not verify_password(password, user.password_hash):
        write_audit_log(db, "vault_unlock_failed", ip_address, user_id=user.id)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid password.")

    mvk = derive_vault_key(password, user.key_derivation_salt)
    vault_ram_store.unlock(user.id, mvk)
    write_audit_log(db, "vault_unlocked", ip_address, user_id=user.id)


def _require_step_up_mfa(db: Session, user: User, totp_code: str, ip_address: str) -> None:
    if not user.mfa or not user.mfa.is_enabled:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MFA required.")
    if not _verify_totp_with_replay_guard(db, user.mfa, totp_code):
        write_audit_log(db, "vault_mfa_failed", ip_address, user_id=user.id)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or replayed step-up TOTP.")


def add_api_key(
    db: Session,
    user: User,
    provider: str,
    label: str,
    raw_api_key: str,
    monthly_cap_usd: float,
    totp_code: str,
    allowed_container_ids: list[str],
    ip_address: str,
) -> APIKey:
    """Encrypt and store a Class 0 API key (requires unlocked Vault + fresh TOTP)."""
    mvk = vault_ram_store.get_mvk(user.id)
    _require_step_up_mfa(db, user, totp_code, ip_address)

    key_id = str(uuid.uuid4())
    aad = _build_aad(user.id, key_id, provider)
    raw_buf = bytearray(raw_api_key.encode("utf-8"))
    try:
        nonce, ciphertext = aes_gcm_encrypt(mvk, bytes(raw_buf), aad=aad)
    finally:
        zero_bytearray(raw_buf)

    record = APIKey(
        id=key_id,
        user_id=user.id,
        provider=provider,
        label=label,
        key_masked=_mask_key(raw_api_key),
        nonce=nonce,
        encrypted_key_blob=ciphertext,
        monthly_cap_usd=monthly_cap_usd,
    )
    db.add(record)
    for cid in allowed_container_ids:
        db.add(KeyContainerScope(api_key_id=key_id, container_id=cid, can_use=True))
    db.commit()
    db.refresh(record)

    write_audit_log(
        db,
        "vault_key_added",
        ip_address,
        user_id=user.id,
        metadata={"key_id": key_id, "provider": provider, "masked": record.key_masked},
    )
    return record


def list_masked_keys(db: Session, user: User) -> list[dict]:
    """Write-only Vault: returns masked metadata only, NEVER raw keys."""
    keys = db.query(APIKey).filter(APIKey.user_id == user.id, APIKey.is_active.is_(True)).all()
    results = []
    for k in keys:
        results.append(
            {
                "id": k.id,
                "provider": k.provider,
                "label": k.label,
                "key_masked": k.key_masked,
                "monthly_cap_usd": k.monthly_cap_usd,
                "spent_usd": k.spent_usd,
                "is_active": k.is_active,
                "allowed_container_ids": [s.container_id for s in k.scopes if s.can_use],
            }
        )
    return results


def rotate_api_key(
    db: Session,
    user: User,
    key_id: str,
    new_raw_api_key: str,
    totp_code: str,
    ip_address: str,
) -> APIKey:
    mvk = vault_ram_store.get_mvk(user.id)
    _require_step_up_mfa(db, user, totp_code, ip_address)

    record = db.query(APIKey).filter(APIKey.id == key_id, APIKey.user_id == user.id, APIKey.is_active.is_(True)).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    aad = _build_aad(user.id, record.id, record.provider)
    raw_buf = bytearray(new_raw_api_key.encode("utf-8"))
    try:
        nonce, ciphertext = aes_gcm_encrypt(mvk, bytes(raw_buf), aad=aad)
    finally:
        zero_bytearray(raw_buf)

    record.nonce = nonce
    record.encrypted_key_blob = ciphertext
    record.key_masked = _mask_key(new_raw_api_key)
    record.key_version += 1
    db.commit()
    db.refresh(record)

    write_audit_log(db, "vault_key_rotated", ip_address, user_id=user.id, metadata={"key_id": key_id})
    return record


def update_container_scope(
    db: Session,
    user: User,
    key_id: str,
    container_id: str,
    can_use: bool,
    totp_code: str,
    ip_address: str,
) -> None:
    _ = vault_ram_store.get_mvk(user.id)
    _require_step_up_mfa(db, user, totp_code, ip_address)

    record = db.query(APIKey).filter(APIKey.id == key_id, APIKey.user_id == user.id, APIKey.is_active.is_(True)).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    scope = (
        db.query(KeyContainerScope)
        .filter(KeyContainerScope.api_key_id == key_id, KeyContainerScope.container_id == container_id)
        .first()
    )
    if scope:
        scope.can_use = can_use
    else:
        db.add(KeyContainerScope(api_key_id=key_id, container_id=container_id, can_use=can_use))
    db.commit()
    write_audit_log(
        db,
        "vault_scope_updated",
        ip_address,
        user_id=user.id,
        metadata={"key_id": key_id, "container_id": container_id, "can_use": can_use},
    )


def delete_api_key(db: Session, user: User, key_id: str, totp_code: str, ip_address: str) -> None:
    _ = vault_ram_store.get_mvk(user.id)
    _require_step_up_mfa(db, user, totp_code, ip_address)

    record = db.query(APIKey).filter(APIKey.id == key_id, APIKey.user_id == user.id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    db.delete(record)
    db.commit()
    write_audit_log(db, "vault_key_deleted", ip_address, user_id=user.id, metadata={"key_id": key_id})


def jit_proxy_infer(
    db: Session,
    user: User,
    api_key_id: str,
    container_id: str,
    prompt: str,
    estimated_cost_usd: float,
    ip_address: str,
    model_name: str | None = None,
    temperature: float = 0.7,
    max_tokens: int = 2000,
    timeout_seconds: int = 60,
    transport=None,
) -> dict:
    """Just-In-Time API Proxy: decrypts key in RAM, executes call, zeros key immediately.

    Containers NEVER receive the raw API key.
    """
    mvk = vault_ram_store.get_mvk(user.id)

    record = (
        db.query(APIKey)
        .filter(APIKey.id == api_key_id, APIKey.user_id == user.id, APIKey.is_active.is_(True))
        .first()
    )
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    # 1. Least-privilege container scope check
    scope = (
        db.query(KeyContainerScope)
        .filter(
            KeyContainerScope.api_key_id == record.id,
            KeyContainerScope.container_id == container_id,
            KeyContainerScope.can_use.is_(True),
        )
        .first()
    )
    if not scope:
        write_audit_log(
            db,
            "vault_proxy_scope_denied",
            ip_address,
            user_id=user.id,
            metadata={"key_id": record.id, "container_id": container_id},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Container '{container_id}' is not authorized to use this API key.",
        )

    # 2. Hard budget cap check
    if (record.spent_usd + estimated_cost_usd) > record.monthly_cap_usd:
        write_audit_log(db, "vault_budget_cap_hit", ip_address, user_id=user.id, metadata={"key_id": record.id})
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Monthly spending cap exceeded. Container execution blocked.",
        )

    # 3. JIT decrypt into mutable bytearray + immediate zeroing
    aad = _build_aad(user.id, record.id, record.provider)
    decrypted_buf: bytearray | None = None
    default_models = {"openai": "gpt-4o", "gemini": "gemini-2.0-flash", "anthropic": "claude-3-5-sonnet-20241022", "mock": "mock-model"}
    target_model = model_name or default_models.get(record.provider, "mock-model")
    try:
        plaintext_bytes = aes_gcm_decrypt(mvk, record.nonce, record.encrypted_key_blob, aad=aad)
        decrypted_buf = bytearray(plaintext_bytes)
        result = execute_cloud_model_call(
            provider=record.provider,
            model_name=target_model,
            raw_api_key=decrypted_buf.decode("utf-8"),
            prompt=prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            transport=transport,
        )
        output_text = (
            f"[Mock {container_id}] {result.output_text}"
            if record.provider == "mock"
            else result.output_text
        )
    finally:
        zero_bytearray(decrypted_buf)

    record.spent_usd = round(record.spent_usd + estimated_cost_usd, 6)
    record.last_used_at = _utcnow()
    db.add(
        CostLedger(
            user_id=user.id,
            api_key_id=record.id,
            container_id=container_id,
            provider=record.provider,
            cost_usd=estimated_cost_usd,
            tokens_used=result.tokens_used,
        )
    )
    db.commit()

    write_audit_log(
        db,
        "vault_jit_proxy_ok",
        ip_address,
        user_id=user.id,
        metadata={"key_id": record.id, "container_id": container_id, "cost_usd": estimated_cost_usd},
    )
    return {
        "provider": record.provider,
        "container_id": container_id,
        "output_text": output_text,
        "spent_usd": record.spent_usd,
        "remaining_cap_usd": round(record.monthly_cap_usd - record.spent_usd, 6),
    }


def get_cost_graph(db: Session, user: User) -> dict:
    """Aggregate CostLedger and APIKey caps into graph-ready series."""
    keys = db.query(APIKey).filter(APIKey.user_id == user.id, APIKey.is_active.is_(True)).all()
    ledger = db.query(CostLedger).filter(CostLedger.user_id == user.id).order_by(CostLedger.created_at.asc()).all()

    total_cap = round(sum(k.monthly_cap_usd for k in keys), 6)
    total_spent = round(sum(row.cost_usd for row in ledger), 6)
    utilization = round((total_spent / total_cap * 100.0), 2) if total_cap > 0 else 0.0

    by_provider_map: dict[str, dict] = {}
    by_container_map: dict[str, dict] = {}
    by_day_map: dict[str, dict] = {}

    for row in ledger:
        p = by_provider_map.setdefault(row.provider, {"provider": row.provider, "spent_usd": 0.0, "tokens_used": 0})
        p["spent_usd"] = round(p["spent_usd"] + row.cost_usd, 6)
        p["tokens_used"] += row.tokens_used

        c = by_container_map.setdefault(row.container_id, {"container_id": row.container_id, "spent_usd": 0.0, "calls": 0})
        c["spent_usd"] = round(c["spent_usd"] + row.cost_usd, 6)
        c["calls"] += 1

        day_key = row.created_at.strftime("%Y-%m-%d")
        d = by_day_map.setdefault(day_key, {"date": day_key, "spent_usd": 0.0, "tokens_used": 0})
        d["spent_usd"] = round(d["spent_usd"] + row.cost_usd, 6)
        d["tokens_used"] += row.tokens_used

    return {
        "total_spent_usd": total_spent,
        "total_cap_usd": total_cap,
        "utilization_pct": utilization,
        "by_provider": list(by_provider_map.values()),
        "by_container": list(by_container_map.values()),
        "series_by_day": list(by_day_map.values()),
    }
