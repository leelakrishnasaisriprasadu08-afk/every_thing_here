"""Pydantic v2 schemas for Phase 7 Work Groups & Controlled Message Bus."""

from pydantic import BaseModel, Field


class CreateWorkGroupRequest(BaseModel):
    group_id: str = Field(min_length=3, max_length=120, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(min_length=2, max_length=120)
    group_type: str = Field(pattern=r"^(research|code|writing|creative|analysis|qa)$")
    container_id: str = Field(min_length=3, max_length=120)
    publishes: list[str] = Field(default_factory=list)
    subscribes: list[str] = Field(default_factory=list)


class WorkGroupResponse(BaseModel):
    id: str
    name: str
    group_type: str
    container_id: str
    publishes: list[str]
    subscribes: list[str]
    is_active: bool


class PublishBusMessageRequest(BaseModel):
    run_id: str = Field(min_length=3, max_length=64)
    sender_group_id: str = Field(min_length=3, max_length=120)
    topic: str = Field(min_length=2, max_length=64)
    payload: str = Field(min_length=1, max_length=32000)


class BusMessageResponse(BaseModel):
    id: str
    run_id: str
    sender_group_id: str
    topic: str
    payload_sanitized: str
    verifier_report_id: str


class GroupTaskInput(BaseModel):
    group_id: str = Field(min_length=3, max_length=120)
    prompt: str = Field(min_length=5, max_length=16000)
    publish_topic: str | None = Field(default=None, max_length=64)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0, le=5.0)
    min_local_ram_mb: int = Field(default=2048, ge=256, le=65536)
    overflow_cloud_container_id: str | None = Field(default=None, max_length=120)


class ParallelGroupRunRequest(BaseModel):
    run_id: str = Field(min_length=3, max_length=64)
    tasks: list[GroupTaskInput] = Field(min_length=1, max_length=12)


class ParallelGroupRunResponse(BaseModel):
    run_id: str
    completed_groups: list[str]
    bus_messages_published: int
    group_outputs: dict[str, str]
    ram_scheduler: dict = Field(default_factory=dict)
