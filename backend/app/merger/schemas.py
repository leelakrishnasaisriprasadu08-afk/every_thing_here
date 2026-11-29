"""Pydantic v2 schemas for Phase 8 Merge Brain & Output Packaging."""

from pydantic import BaseModel, Field


class DeliverableItem(BaseModel):
    group_type: str = Field(pattern=r"^(code|writing|creative|research|analysis|qa)$")
    filename: str = Field(min_length=2, max_length=120)
    content: str = Field(min_length=1, max_length=100000)
    metadata: dict = Field(default_factory=dict)


class MergeAssembleRequest(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    run_id: str | None = Field(default=None, max_length=64)
    expected_brand_name: str | None = Field(default=None, max_length=120)
    deliverables: list[DeliverableItem] = Field(default_factory=list)


class MergePackageResponse(BaseModel):
    package_id: str
    title: str
    status: str
    consistency_score: int
    quality_gate_passed: bool
    conflicts: list[dict]
    package_manifest: dict
    summary_md: str
    verifier_report_id: str | None = None
