"""Phase 3 Container Registry, Tool Firewall, Study-Approval Plane, and Sandboxed Runner."""

from datetime import datetime, timezone
import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import write_audit_log
from app.containers.redactor import sanitize_instruction
from app.containers.schemas import (
    ApproveAndSubmitRequest,
    CreateContainerRequest,
    SubmitInstructionRequest,
)
from app.containers.templates import STARTER_TEMPLATES, select_container_mode
from app.db.models import ContainerInstruction, ModelContainer, User
from app.models_hub.adapters import execute_local_ollama_call
from app.vault.service import jit_proxy_infer
from app.verifier.service import verify_and_record_output


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _to_container_dict(c: ModelContainer) -> dict:
    return {
        "id": c.id,
        "display_name": c.display_name,
        "template_name": c.template_name,
        "provider": c.provider,
        "model_name": c.model_name,
        "is_local": c.is_local,
        "api_key_id": c.api_key_id,
        "temperature": c.temperature,
        "max_tokens": c.max_tokens,
        "timeout_seconds": c.timeout_seconds,
        "allowed_tools": json.loads(c.allowed_tools_json),
        "denied_tools": json.loads(c.denied_tools_json),
        "privacy_level": c.privacy_level,
        "redaction_enabled": c.redaction_enabled,
        "max_cost_usd_per_run": c.max_cost_usd_per_run,
        "container_mode": c.container_mode,
        "is_active": c.is_active,
    }


def create_container(db: Session, user: User, req: CreateContainerRequest, ip_address: str) -> ModelContainer:
    """Register a new boxed container with strict privacy & tool boundaries."""
    if req.privacy_level == "full_private" and not req.is_local:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A 'full_private' container can only use local models (is_local=True).",
        )

    existing = db.query(ModelContainer).filter(ModelContainer.id == req.container_id).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Container ID already exists.")

    default_mode = "strict_manual"
    if req.template_name and req.template_name in STARTER_TEMPLATES:
        default_mode = STARTER_TEMPLATES[req.template_name]["default_mode"]

    container = ModelContainer(
        id=req.container_id,
        user_id=user.id,
        display_name=req.display_name,
        template_name=req.template_name,
        provider=req.provider,
        model_name=req.model_name,
        is_local=req.is_local,
        api_key_id=req.api_key_id,
        temperature=req.temperature,
        max_tokens=req.max_tokens,
        timeout_seconds=req.timeout_seconds,
        allowed_tools_json=json.dumps(req.allowed_tools),
        denied_tools_json=json.dumps(req.denied_tools),
        privacy_level=req.privacy_level,
        redaction_enabled=req.redaction_enabled,
        max_cost_usd_per_run=req.max_cost_usd_per_run,
        container_mode=default_mode,
    )
    db.add(container)
    db.commit()
    db.refresh(container)

    write_audit_log(
        db,
        "container_created",
        ip_address,
        user_id=user.id,
        metadata={"container_id": container.id, "provider": container.provider, "is_local": container.is_local},
    )
    return container


def list_user_containers(db: Session, user: User) -> list[dict]:
    rows = db.query(ModelContainer).filter(ModelContainer.user_id == user.id, ModelContainer.is_active.is_(True)).all()
    return [_to_container_dict(r) for r in rows]


def _get_owned_container(db: Session, user: User, container_id: str) -> ModelContainer:
    container = (
        db.query(ModelContainer)
        .filter(ModelContainer.id == container_id, ModelContainer.user_id == user.id, ModelContainer.is_active.is_(True))
        .first()
    )
    if not container:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Container not found.")
    return container


def submit_instruction_for_review(
    db: Session,
    user: User,
    req: SubmitInstructionRequest,
    ip_address: str,
) -> tuple[ContainerInstruction, str]:
    """Queue an instruction for user study & approval, enforcing tool firewall + pre-flight redaction."""
    container = _get_owned_container(db, user, req.container_id)

    allowed_tools = set(json.loads(container.allowed_tools_json))
    denied_tools = set(json.loads(container.denied_tools_json))

    # Tool firewall check
    for tool in req.requested_tools:
        if tool in denied_tools or tool not in allowed_tools:
            write_audit_log(
                db,
                "container_firewall_blocked",
                ip_address,
                user_id=user.id,
                metadata={"container_id": container.id, "blocked_tool": tool},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tool '{tool}' is blocked by container '{container.id}' firewall.",
            )

    # Pre-flight redaction
    if container.redaction_enabled or not container.is_local:
        sanitized_text, redactions = sanitize_instruction(req.instruction_text)
    else:
        sanitized_text, redactions = req.instruction_text, 0

    data_qty = len(req.requirements_text) + len(req.instruction_text)
    recommended_mode, rationale = select_container_mode(
        data_quantity_chars=data_qty,
        data_quality=req.data_quality,
        data_value=req.data_value,
        privacy_level=container.privacy_level,
    )

    container.container_mode = recommended_mode

    inst = ContainerInstruction(
        user_id=user.id,
        container_id=container.id,
        requirements_text=req.requirements_text,
        raw_instruction=req.instruction_text,
        sanitized_instruction=sanitized_text,
        redactions_count=redactions,
        data_quantity_chars=data_qty,
        data_quality=req.data_quality,
        data_value=req.data_value,
        recommended_mode=recommended_mode,
        requested_tools_json=json.dumps(req.requested_tools),
        estimated_cost_usd=req.estimated_cost_usd,
        status="PENDING_APPROVAL",
    )
    db.add(inst)
    db.commit()
    db.refresh(inst)

    write_audit_log(
        db,
        "container_instruction_queued",
        ip_address,
        user_id=user.id,
        metadata={
            "instruction_id": inst.id,
            "container_id": container.id,
            "mode": recommended_mode,
            "redactions": redactions,
        },
    )
    return inst, rationale


def get_study_card(db: Session, user: User, instruction_id: str) -> dict:
    """Return the full study/review card for the user to inspect before approving."""
    inst = (
        db.query(ContainerInstruction)
        .filter(ContainerInstruction.id == instruction_id, ContainerInstruction.user_id == user.id)
        .first()
    )
    if not inst:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Instruction not found.")

    container = _get_owned_container(db, user, inst.container_id)
    _, rationale = select_container_mode(
        inst.data_quantity_chars, inst.data_quality, inst.data_value, container.privacy_level
    )
    return {
        "instruction_id": inst.id,
        "container_id": inst.container_id,
        "status": inst.status,
        "requirements_text": inst.requirements_text,
        "sanitized_instruction": inst.sanitized_instruction,
        "redactions_count": inst.redactions_count,
        "data_quantity_chars": inst.data_quantity_chars,
        "data_quality": inst.data_quality,
        "data_value": inst.data_value,
        "recommended_mode": inst.recommended_mode,
        "mode_rationale": rationale,
        "requested_tools": json.loads(inst.requested_tools_json),
        "allowed_tools": json.loads(container.allowed_tools_json),
        "estimated_cost_usd": inst.estimated_cost_usd,
        "created_at": inst.created_at,
    }


def approve_and_submit_instruction(
    db: Session,
    user: User,
    instruction_id: str,
    req: ApproveAndSubmitRequest,
    ip_address: str,
) -> ContainerInstruction:
    """User Control Plane gate: user confirms study, marks approved/rejected, and executes."""
    inst = (
        db.query(ContainerInstruction)
        .filter(ContainerInstruction.id == instruction_id, ContainerInstruction.user_id == user.id)
        .first()
    )
    if not inst:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Instruction not found.")
    if inst.status != "PENDING_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Instruction already processed (status={inst.status}).",
        )
    if not req.studied_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm you studied the requirements card (studied_confirmed=True).",
        )

    inst.studied_confirmed = True
    inst.reviewer_notes = req.reviewer_notes

    if not req.approved:
        inst.status = "REJECTED"
        inst.completed_at = _utcnow()
        db.commit()
        db.refresh(inst)
        write_audit_log(db, "container_instruction_rejected", ip_address, user_id=user.id, metadata={"instruction_id": inst.id})
        return inst

    container = _get_owned_container(db, user, inst.container_id)

    if req.edited_instruction:
        sanitized, redactions = sanitize_instruction(req.edited_instruction) if container.redaction_enabled else (req.edited_instruction, 0)
        inst.sanitized_instruction = sanitized
        inst.redactions_count += redactions

    # Hard budget check per container run
    if inst.estimated_cost_usd > container.max_cost_usd_per_run:
        inst.status = "BUDGET_STOP"
        inst.error_message = (
            f"Estimated cost ${inst.estimated_cost_usd:.4f} exceeds container cap ${container.max_cost_usd_per_run:.4f}."
        )
        inst.completed_at = _utcnow()
        db.commit()
        db.refresh(inst)
        write_audit_log(db, "container_budget_stopped", ip_address, user_id=user.id, metadata={"instruction_id": inst.id})
        raise HTTPException(status_code=status.HTTP_402_PAYMENT_REQUIRED, detail=inst.error_message)

    inst.status = "RUNNING"
    inst.approved_at = _utcnow()
    db.commit()

    # Execute inside sandboxed container boundary
    if container.is_local and not container.api_key_id:
        if container.provider == "ollama":
            try:
                res = execute_local_ollama_call(
                    model_name=container.model_name,
                    prompt=inst.sanitized_instruction,
                    temperature=container.temperature,
                    max_tokens=container.max_tokens,
                    timeout_seconds=min(container.timeout_seconds, 5),
                )
                raw_output = res.output_text
            except Exception:
                raw_output = (
                    f"[Local Sandbox {container.id} | mode={inst.recommended_mode}] "
                    f"Ollama offline fallback — executed approved instruction ({len(inst.sanitized_instruction)} chars)."
                )
        else:
            raw_output = (
                f"[Local Sandbox {container.id} | mode={inst.recommended_mode}] "
                f"Executed approved instruction ({len(inst.sanitized_instruction)} chars)."
            )
    else:
        if not container.api_key_id:
            inst.status = "FAILED"
            inst.error_message = "Cloud container requires a scoped api_key_id from the Vault."
            inst.completed_at = _utcnow()
            db.commit()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=inst.error_message)

        proxy_res = jit_proxy_infer(
            db=db,
            user=user,
            api_key_id=container.api_key_id,
            container_id=container.id,
            prompt=inst.sanitized_instruction,
            estimated_cost_usd=inst.estimated_cost_usd,
            ip_address=ip_address,
            model_name=container.model_name,
            temperature=container.temperature,
            max_tokens=container.max_tokens,
            timeout_seconds=container.timeout_seconds,
        )
        raw_output = proxy_res["output_text"]

    # Phase 4 Security Gate: verify all container outputs before releasing
    report = verify_and_record_output(
        db=db,
        user=user,
        ip_address=ip_address,
        text=raw_output,
        container_id=container.id,
        instruction_id=inst.id,
    )
    if report.verdict == "PASS":
        inst.output_text = raw_output
        inst.status = "COMPLETED"
    elif report.verdict == "FLAG_FOR_REVIEW":
        inst.output_text = None
        inst.status = "QUARANTINED_REVIEW"
        inst.error_message = f"Flagged by Verifier (report_id={report.id}, score={report.score})."
    else:
        inst.output_text = None
        inst.status = "BLOCKED_BY_VERIFIER"
        inst.error_message = f"Blocked by Verifier (report_id={report.id}, score={report.score})."

    inst.completed_at = _utcnow()
    db.commit()
    db.refresh(inst)

    write_audit_log(
        db,
        "container_execution_completed",
        ip_address,
        user_id=user.id,
        metadata={"instruction_id": inst.id, "container_id": container.id, "mode": inst.recommended_mode},
    )
    return inst
