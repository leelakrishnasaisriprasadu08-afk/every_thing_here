"""Pydantic v2 schemas for Phase 3 Boxed Model Containers & User Control Plane."""

from datetime import datetime
from pydantic import BaseModel, Field


class CreateContainerRequest(BaseModel):
    container_id: str = Field(min_length=3, max_length=120, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    display_name: str = Field(min_length=2, max_length=120)
    template_name: str | None = None
    provider: str = Field(pattern=r"^(ollama|mock|openai|gemini|anthropic)$")
    model_name: str = Field(min_length=2, max_length=120)
    is_local: bool = True
    api_key_id: str | None = None
    temperature: float = Field(default=0.3, ge=0.0, le=2.0)
    max_tokens: int = Field(default=2000, ge=64, le=128000)
    timeout_seconds: int = Field(default=60, ge=5, le=600)
    allowed_tools: list[str] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)
    privacy_level: str = Field(default="full_private", pattern=r"^(full_private|public_only)$")
    redaction_enabled: bool = True
    max_cost_usd_per_run: float = Field(default=0.05, ge=0.0, le=100.0)


class ContainerResponse(BaseModel):
    id: str
    display_name: str
    template_name: str | None
    provider: str
    model_name: str
    is_local: bool
    api_key_id: str | None
    temperature: float
    max_tokens: int
    timeout_seconds: int
    allowed_tools: list[str]
    denied_tools: list[str]
    privacy_level: str
    redaction_enabled: bool
    max_cost_usd_per_run: float
    container_mode: str
    is_active: bool


class SubmitInstructionRequest(BaseModel):
    container_id: str = Field(min_length=3, max_length=120)
    requirements_text: str = Field(min_length=10, max_length=50000)
    instruction_text: str = Field(min_length=5, max_length=32000)
    data_quality: str = Field(default="medium", pattern=r"^(low|medium|high)$")
    data_value: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    requested_tools: list[str] = Field(default_factory=list)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0, le=100.0)


class StudyCardResponse(BaseModel):
    """Structured review card the user studies before marking Approved & Submitting."""
    instruction_id: str
    container_id: str
    status: str
    requirements_text: str
    sanitized_instruction: str
    redactions_count: int
    data_quantity_chars: int
    data_quality: str
    data_value: str
    recommended_mode: str
    mode_rationale: str
    requested_tools: list[str]
    allowed_tools: list[str]
    estimated_cost_usd: float
    created_at: datetime


class ApproveAndSubmitRequest(BaseModel):
    studied_confirmed: bool = Field(description="User confirms they studied the requirements & review card.")
    approved: bool = Field(description="True to approve & execute; False to reject.")
    edited_instruction: str | None = Field(default=None, min_length=5, max_length=32000)
    reviewer_notes: str | None = Field(default=None, max_length=1000)


class InstructionExecutionResponse(BaseModel):
    instruction_id: str
    container_id: str
    status: str
    recommended_mode: str
    output_text: str | None = None
    error_message: str | None = None
