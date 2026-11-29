"""Pydantic v2 schemas for Phase 6 Orchestrator (Max 12 Models + Mid-Progress Failover)."""

from pydantic import BaseModel, Field


MAX_MODELS_PER_WORK = 12


class WorkStepInput(BaseModel):
    step_name: str = Field(min_length=2, max_length=120)
    preferred_container_id: str = Field(min_length=3, max_length=120)
    prompt: str = Field(min_length=5, max_length=16000)
    estimated_cost_usd: float = Field(default=0.005, ge=0.0, le=10.0)


class ExpectedOutputContract(BaseModel):
    expected_output_summary: str = Field(min_length=5, max_length=4000)
    expected_format: str = Field(default="markdown", pattern=r"^(markdown|json|code|mixed)$")
    required_keywords: list[str] = Field(default_factory=list)
    min_length_chars: int = Field(default=20, ge=1, le=50000)


class CreateAndRunWorkRequest(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    goal_text: str = Field(min_length=5, max_length=16000)
    assigned_container_ids: list[str] = Field(min_length=1, max_length=MAX_MODELS_PER_WORK)
    steps: list[WorkStepInput] = Field(min_length=1, max_length=24)
    expected_output: ExpectedOutputContract | None = None


class PlanWorkResponse(BaseModel):
    work_id: str
    title: str
    status: str  # AWAITING_EXPECTED_CONFIRMATION
    assigned_models_count: int
    total_steps: int
    expected_output: ExpectedOutputContract
    message: str


class ConfirmExpectedAndRunRequest(BaseModel):
    expected_confirmed: bool = Field(description="User confirms the expected output definition before models run.")
    updated_expected_output: ExpectedOutputContract | None = None


class OrchestratedWorkResponse(BaseModel):
    work_id: str
    title: str
    status: str
    assigned_models_count: int
    completed_steps_count: int
    total_steps: int
    checkpoint_summary: str
    failover_events: list[dict]
    expected_output: dict = Field(default_factory=dict)
    comparison_report: dict = Field(default_factory=dict)
    final_output: str | None = None
