"""Pydantic v2 schemas for Phase 4 Malicious File & Output Verifier."""

from datetime import datetime
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    text: str | None = Field(default=None, max_length=200000)
    filename: str | None = Field(default=None, max_length=255)
    file_base64: str | None = Field(default=None, max_length=500000)
    container_id: str | None = None


class FindingItem(BaseModel):
    category: str
    severity: str
    penalty: int
    detail: str


class VerifierReportResponse(BaseModel):
    report_id: str
    content_type: str
    score: int
    verdict: str  # PASS | FLAG_FOR_REVIEW | BLOCK
    findings: list[FindingItem]
    signature_hmac: str | None = None
    user_override_released: bool = False
    released_content: str | None = None
    created_at: datetime


class ReleaseQuarantinedRequest(BaseModel):
    acknowledge_risk: bool = Field(description="User explicitly acknowledges the flagged warnings.")
