"""Encrypted Online Backup & Offline Restore Router (Zero Plaintext Secrets)."""

import base64
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session, write_audit_log
from app.core.rate_limit import rate_limiter
from app.core.security import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    derive_vault_key,
    generate_salt_hex,
    zero_bytearray,
)
from app.db.database import get_db
from app.db.models import APIKey, ModelContainer, User, UserSession

router = APIRouter(prefix="/backup", tags=["Online Encrypted Backup & Offline Sync"])


class BackupExportRequest(BaseModel):
    backup_passphrase: str = Field(min_length=12, max_length=128)


class BackupBundleResponse(BaseModel):
    version: str = "1.0"
    salt_hex: str
    nonce_b64: str
    encrypted_bundle_b64: str
    containers_count: int
    encrypted_keys_count: int


class BackupRestoreRequest(BaseModel):
    backup_passphrase: str = Field(min_length=12, max_length=128)
    salt_hex: str
    nonce_b64: str
    encrypted_bundle_b64: str


@router.post("/export-encrypted", response_model=BackupBundleResponse)
def export_encrypted_backup(
    payload: BackupExportRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    """Export containers and already-encrypted Vault blobs into an AES-256-GCM backup bundle."""
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    ip = request.client.host if request.client else "127.0.0.1"

    containers = db.query(ModelContainer).filter(ModelContainer.user_id == user.id, ModelContainer.is_active.is_(True)).all()
    keys = db.query(APIKey).filter(APIKey.user_id == user.id, APIKey.is_active.is_(True)).all()

    bundle_dict = {
        "user_id": user.id,
        "containers": [
            {
                "id": c.id,
                "display_name": c.display_name,
                "template_name": c.template_name,
                "provider": c.provider,
                "model_name": c.model_name,
                "is_local": c.is_local,
                "temperature": c.temperature,
                "max_tokens": c.max_tokens,
                "timeout_seconds": c.timeout_seconds,
                "allowed_tools_json": c.allowed_tools_json,
                "denied_tools_json": c.denied_tools_json,
                "privacy_level": c.privacy_level,
                "redaction_enabled": c.redaction_enabled,
                "max_cost_usd_per_run": c.max_cost_usd_per_run,
            }
            for c in containers
        ],
        # Only already-encrypted blobs are exported; raw API keys NEVER appear
        "encrypted_api_keys": [
            {
                "id": k.id,
                "provider": k.provider,
                "label": k.label,
                "nonce_b64": base64.b64encode(k.nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(k.encrypted_key_blob).decode("ascii"),
            }
            for k in keys
        ],
    }

    salt_hex = generate_salt_hex(32)
    backup_key = derive_vault_key(payload.backup_passphrase, salt_hex)
    try:
        nonce, ciphertext = aes_gcm_encrypt(
            backup_key,
            json.dumps(bundle_dict).encode("utf-8"),
            aad=f"backup:{user.id}".encode("utf-8"),
        )
    finally:
        zero_bytearray(backup_key)

    write_audit_log(db, "backup_exported", ip, user_id=user.id, metadata={"containers": len(containers)})
    return BackupBundleResponse(
        salt_hex=salt_hex,
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        encrypted_bundle_b64=base64.b64encode(ciphertext).decode("ascii"),
        containers_count=len(containers),
        encrypted_keys_count=len(keys),
    )


@router.post("/restore-encrypted")
def restore_encrypted_backup(
    payload: BackupRestoreRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    """Decrypt and restore containers from an encrypted online backup bundle."""
    user, _ = auth
    rate_limiter.check("vault_write", user.id)
    ip = request.client.host if request.client else "127.0.0.1"

    backup_key = derive_vault_key(payload.backup_passphrase, payload.salt_hex)
    try:
        plaintext = aes_gcm_decrypt(
            backup_key,
            base64.b64decode(payload.nonce_b64),
            base64.b64decode(payload.encrypted_bundle_b64),
            aad=f"backup:{user.id}".encode("utf-8"),
        )
        bundle = json.loads(plaintext.decode("utf-8"))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to decrypt backup bundle. Wrong passphrase or tampered data.",
        )
    finally:
        zero_bytearray(backup_key)

    restored = 0
    for c_data in bundle.get("containers", []):
        if not db.query(ModelContainer).filter(ModelContainer.id == c_data["id"]).first():
            db.add(ModelContainer(user_id=user.id, **c_data))
            restored += 1
    db.commit()
    write_audit_log(db, "backup_restored", ip, user_id=user.id, metadata={"restored_containers": restored})
    return {"message": "Backup decrypted and restored.", "restored_containers": restored}
