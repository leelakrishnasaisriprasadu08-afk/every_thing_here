"""Data-First SQLAlchemy ORM models for Phase 1 (Auth) and Phase 2 (API Vault)."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    key_derivation_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    mfa: Mapped["MFACredential | None"] = relationship(back_populates="user", uselist=False, cascade="all, delete-orphan")
    devices: Mapped[list["TrustedDevice"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    sessions: Mapped[list["UserSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    api_keys: Mapped[list["APIKey"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    passkeys: Mapped[list["PasskeyCredential"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    hex_records: Mapped[list["HexDatabaseRecord"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class MFACredential(Base):
    __tablename__ = "mfa_credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    totp_secret_nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    totp_secret_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    backup_codes_hashes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    last_used_totp_step: Mapped[int | None] = mapped_column(Integer, nullable=True)  # Replay protection
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="mfa")


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"
    __table_args__ = (UniqueConstraint("user_id", "device_fingerprint_hash", name="uq_user_device"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    device_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Local Workstation")
    is_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="devices")


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("trusted_devices.id", ondelete="CASCADE"), nullable=False)
    family_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    refresh_token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="sessions")


class VerificationToken(Base):
    __tablename__ = "verification_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)  # email_verify | device_approve
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)  # e.g., device_id
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class APIKey(Base):
    """Phase 2: Class 0 Encrypted API Key Vault entry."""
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # openai | gemini | anthropic | custom
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    key_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    encrypted_key_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    monthly_cap_usd: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    spent_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="api_keys")
    scopes: Mapped[list["KeyContainerScope"]] = relationship(back_populates="api_key", cascade="all, delete-orphan")


class KeyContainerScope(Base):
    """Phase 2: Least-privilege binding between an APIKey and a specific Container ID."""
    __tablename__ = "key_container_scopes"
    __table_args__ = (UniqueConstraint("api_key_id", "container_id", name="uq_key_container"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    api_key_id: Mapped[str] = mapped_column(String(36), ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=False)
    container_id: Mapped[str] = mapped_column(String(120), nullable=False)
    can_use: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    api_key: Mapped["APIKey"] = relationship(back_populates="scopes")


class ModelContainer(Base):
    """Phase 3: Boxed execution environment for a single local or cloud AI model."""
    __tablename__ = "model_containers"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    template_name: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Model binding
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # ollama | mock | openai | gemini | anthropic
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    is_local: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    api_key_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True)

    # Boxed model parameters
    temperature: Mapped[float] = mapped_column(Float, default=0.3, nullable=False)
    max_tokens: Mapped[int] = mapped_column(Integer, default=2000, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)

    # Tool firewall & data scope (JSON lists)
    allowed_tools_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    denied_tools_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    privacy_level: Mapped[str] = mapped_column(String(32), default="full_private", nullable=False)  # full_private | public_only
    redaction_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Budget & container mode
    max_cost_usd_per_run: Mapped[float] = mapped_column(Float, default=0.05, nullable=False)
    container_mode: Mapped[str] = mapped_column(String(32), default="strict_manual", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    instructions: Mapped[list["ContainerInstruction"]] = relationship(back_populates="container", cascade="all, delete-orphan")


class ContainerInstruction(Base):
    """Phase 3: User Control Plane queue — requires user study & explicit approval before execution."""
    __tablename__ = "container_instructions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    container_id: Mapped[str] = mapped_column(String(120), ForeignKey("model_containers.id", ondelete="CASCADE"), index=True, nullable=False)

    # Requirements & data classification
    requirements_text: Mapped[str] = mapped_column(Text, nullable=False)
    raw_instruction: Mapped[str] = mapped_column(Text, nullable=False)
    sanitized_instruction: Mapped[str] = mapped_column(Text, nullable=False)
    redactions_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Data quantity, quality, and value -> drives container mode recommendation
    data_quantity_chars: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    data_quality: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)  # low | medium | high
    data_value: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)  # low | medium | high | critical
    recommended_mode: Mapped[str] = mapped_column(String(32), default="strict_manual", nullable=False)

    # Requested tools & cost estimate
    requested_tools_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    estimated_cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Approval & execution state
    status: Mapped[str] = mapped_column(String(32), default="PENDING_APPROVAL", nullable=False)
    studied_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    output_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    container: Mapped["ModelContainer"] = relationship(back_populates="instructions")


class VerifierReport(Base):
    """Phase 4: Security scan report for every container output or generated file."""
    __tablename__ = "verifier_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    container_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    instruction_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    content_type: Mapped[str] = mapped_column(String(16), nullable=False)  # code | sql | file | text
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)  # PASS | FLAG_FOR_REVIEW | BLOCK
    findings_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    signature_hmac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_override_released: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    quarantined_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CostLedger(Base):
    """Time-series API cost ledger for building the Vault Cost Graph."""
    __tablename__ = "cost_ledger"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    api_key_id: Mapped[str] = mapped_column(String(36), ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=False)
    container_id: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class OrchestratedWork(Base):
    """Phase 6: Multi-model work job (max 12 models) with checkpointed progress & failover."""
    __tablename__ = "orchestrated_works"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    goal_text: Mapped[str] = mapped_column(Text, nullable=False)
    assigned_container_ids_json: Mapped[str] = mapped_column(Text, nullable=False)  # max 12
    steps_json: Mapped[str] = mapped_column(Text, nullable=False)
    completed_steps_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checkpoint_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    failover_log_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    expected_contract_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    expected_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    comparison_report_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    final_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)  # PENDING | RUNNING | COMPLETED | FAILED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WorkGroup(Base):
    """Phase 7: Specialized team of a container with strict Pub/Sub bus contracts."""
    __tablename__ = "work_groups"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    group_type: Mapped[str] = mapped_column(String(32), nullable=False)  # research | code | writing | creative | analysis | qa
    container_id: Mapped[str] = mapped_column(String(120), ForeignKey("model_containers.id", ondelete="CASCADE"), nullable=False)
    publishes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    subscribes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class BusMessage(Base):
    """Phase 7: Schema-checked, redacted, Verifier-cleared message on the Controlled Bus."""
    __tablename__ = "bus_messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    run_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    sender_group_id: Mapped[str] = mapped_column(String(120), nullable=False)
    topic: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    payload_sanitized: Mapped[str] = mapped_column(Text, nullable=False)
    verifier_report_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class MergedPackage(Base):
    """Phase 8: Final consistency-checked, quality-gated, Verifier-signed deliverable package."""
    __tablename__ = "merged_packages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    run_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    consistency_score: Mapped[int] = mapped_column(Integer, nullable=False)
    quality_gate_passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    conflicts_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    package_manifest_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    summary_md: Mapped[str] = mapped_column(Text, nullable=False)
    verifier_report_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # READY | NEEDS_REVIEW | BLOCKED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class MobileOTPChallenge(Base):
    """Real-time Mobile SMS OTP challenge storing phone & hashed OTP in hexadecimal."""
    __tablename__ = "mobile_otp_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    phone_hex: Mapped[str] = mapped_column(String(128), nullable=False)
    phone_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    otp_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class PasskeyCredential(Base):
    """WebAuthn / FIDO2 Passkey credential stored with hexadecimal keys & IDs."""
    __tablename__ = "passkey_credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    credential_id_hex: Mapped[str] = mapped_column(String(512), unique=True, index=True, nullable=False)
    public_key_hex: Mapped[str] = mapped_column(Text, nullable=False)
    rp_id: Mapped[str] = mapped_column(String(120), nullable=False, default="127.0.0.1")
    device_name: Mapped[str] = mapped_column(String(120), nullable=False, default="WebAuthn Passkey")
    sign_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["User"] = relationship(back_populates="passkeys")


class HexDatabaseRecord(Base):
    """Structured database log encoding non-secret credential & usage snapshots strictly in hexadecimal."""
    __tablename__ = "hex_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True)
    record_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    hex_payload: Mapped[str] = mapped_column(Text, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    supabase_status: Mapped[str] = mapped_column(String(64), default="local_hex", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User | None"] = relationship(back_populates="hex_records")

