"""Pydantic v2 schemas for Phase 2 Encrypted API Key Vault."""

from pydantic import BaseModel, Field


class VaultUnlockRequest(BaseModel):
    password: str = Field(min_length=12, max_length=128)


class AddAPIKeyRequest(BaseModel):
    provider: str = Field(pattern=r"^(openai|gemini|anthropic|mock|custom)$")
    label: str = Field(min_length=2, max_length=120)
    raw_api_key: str = Field(min_length=8, max_length=512)
    monthly_cap_usd: float = Field(default=10.0, gt=0.0, le=10000.0)
    totp_code: str = Field(pattern=r"^\d{6}$")
    allowed_container_ids: list[str] = Field(default_factory=list)


class APIKeyMaskedResponse(BaseModel):
    id: str
    provider: str
    label: str
    key_masked: str  # Always "BACKEND_ONLY_HIDDEN" — keys are never visible
    monthly_cap_usd: float
    spent_usd: float
    is_active: bool
    allowed_container_ids: list[str]


class CostGraphResponse(BaseModel):
    total_spent_usd: float
    total_cap_usd: float
    utilization_pct: float
    by_provider: list[dict]
    by_container: list[dict]
    series_by_day: list[dict]


class RotateAPIKeyRequest(BaseModel):
    new_raw_api_key: str = Field(min_length=8, max_length=512)
    totp_code: str = Field(pattern=r"^\d{6}$")


class ScopeUpdateRequest(BaseModel):
    container_id: str = Field(min_length=2, max_length=120)
    can_use: bool
    totp_code: str = Field(pattern=r"^\d{6}$")


class ProxyInferRequest(BaseModel):
    api_key_id: str
    container_id: str = Field(min_length=2, max_length=120)
    prompt: str = Field(min_length=1, max_length=32000)
    estimated_cost_usd: float = Field(default=0.001, ge=0.0, le=10.0)


class ProxyInferResponse(BaseModel):
    provider: str
    container_id: str
    output_text: str
    spent_usd: float
    remaining_cap_usd: float
