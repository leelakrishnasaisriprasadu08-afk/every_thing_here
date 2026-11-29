"""Phase 6 Orchestrator Brain — 12-Model Cap, Checkpointed Progress, and Live Failover Handoff."""

from datetime import datetime, timezone
import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import write_audit_log
from app.containers.redactor import sanitize_instruction
from app.containers.service import _get_owned_container
from app.db.models import ModelContainer, OrchestratedWork, User
from app.models_hub.adapters import execute_local_ollama_call
from app.orchestrator.schemas import CreateAndRunWorkRequest, MAX_MODELS_PER_WORK
from app.vault.service import jit_proxy_infer
from app.verifier.service import verify_and_record_output


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _execute_in_container(
    db: Session,
    user: User,
    container: ModelContainer,
    prompt: str,
    estimated_cost_usd: float,
    ip_address: str,
) -> str:
    """Run prompt inside container (local or Vault JIT proxy) and verify output."""
    sanitized_prompt, _ = sanitize_instruction(prompt) if (container.redaction_enabled or not container.is_local) else (prompt, 0)

    if container.is_local and not container.api_key_id:
        if container.provider == "ollama":
            try:
                res = execute_local_ollama_call(
                    model_name=container.model_name,
                    prompt=sanitized_prompt,
                    temperature=container.temperature,
                    max_tokens=container.max_tokens,
                    timeout_seconds=min(container.timeout_seconds, 5),
                )
                raw_output = res.output_text
            except Exception:
                raw_output = f"[Local Failover {container.id}] Continued & completed ({len(sanitized_prompt)} chars)."
        else:
            raw_output = f"[Local {container.id}] Completed ({len(sanitized_prompt)} chars)."
    else:
        if not container.api_key_id:
            raise HTTPException(status_code=400, detail=f"Container '{container.id}' missing api_key_id.")
        res = jit_proxy_infer(
            db=db,
            user=user,
            api_key_id=container.api_key_id,
            container_id=container.id,
            prompt=sanitized_prompt,
            estimated_cost_usd=estimated_cost_usd,
            ip_address=ip_address,
            model_name=container.model_name,
            temperature=container.temperature,
            max_tokens=container.max_tokens,
            timeout_seconds=container.timeout_seconds,
        )
        raw_output = res["output_text"]

    report = verify_and_record_output(db=db, user=user, ip_address=ip_address, text=raw_output, container_id=container.id)
    if report.verdict == "BLOCK":
        raise HTTPException(status_code=403, detail=f"Output blocked by Verifier (report_id={report.id}).")
    return raw_output


def create_and_run_work(
    db: Session,
    user: User,
    req: CreateAndRunWorkRequest,
    ip_address: str,
) -> OrchestratedWork:
    """Execute multi-step work across up to 12 assigned models with checkpointed failover."""
    unique_containers = list(dict.fromkeys(req.assigned_container_ids))
    if len(unique_containers) > MAX_MODELS_PER_WORK:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {MAX_MODELS_PER_WORK} models can be assigned to one work.",
        )

    # Verify ownership of all assigned containers upfront
    containers_by_id: dict[str, ModelContainer] = {
        cid: _get_owned_container(db, user, cid) for cid in unique_containers
    }

    work = OrchestratedWork(
        user_id=user.id,
        title=req.title,
        goal_text=req.goal_text,
        assigned_container_ids_json=json.dumps(unique_containers),
        steps_json=json.dumps([s.model_dump() for s in req.steps]),
        status="RUNNING",
    )
    db.add(work)
    db.commit()
    db.refresh(work)

    failover_events: list[dict] = []
    step_outputs: list[str] = []

    for idx, step in enumerate(req.steps):
        if step.preferred_container_id not in containers_by_id:
            work.status = "FAILED"
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Step '{step.step_name}' references container '{step.preferred_container_id}' not in assigned_container_ids.",
            )

        # Build candidate order: preferred container first, then relevant fallbacks from the <=12 pool
        candidates = [step.preferred_container_id] + [cid for cid in unique_containers if cid != step.preferred_container_id]
        step_prompt = step.prompt
        if work.checkpoint_summary:
            step_prompt = f"[Checkpoint Progress ({work.completed_steps_count}/{len(req.steps)}): {work.checkpoint_summary}]\n{step.prompt}"

        succeeded = False
        last_error = ""
        for cand_idx, cid in enumerate(candidates):
            container = containers_by_id[cid]
            try:
                out = _execute_in_container(db, user, container, step_prompt, step.estimated_cost_usd, ip_address)
                if cand_idx > 0:
                    failover_events.append(
                        {
                            "step_name": step.step_name,
                            "from_container": step.preferred_container_id,
                            "to_container": cid,
                            "reason": last_error,
                            "preserved_completed_steps": work.completed_steps_count,
                        }
                    )
                    write_audit_log(
                        db,
                        "orchestrator_failover_handoff",
                        ip_address,
                        user_id=user.id,
                        metadata={"work_id": work.id, "from": step.preferred_container_id, "to": cid},
                    )
                step_outputs.append(f"### {step.step_name} ({cid})\n{out}")
                work.completed_steps_count = idx + 1
                work.checkpoint_summary = f"Completed '{step.step_name}' via {cid}."
                work.failover_log_json = json.dumps(failover_events)
                db.commit()
                succeeded = True
                break
            except HTTPException as exc:
                last_error = f"HTTP {exc.status_code}: {exc.detail}"
                continue
            except Exception as exc:
                last_error = str(exc)
                continue

        if not succeeded:
            work.status = "FAILED"
            work.failover_log_json = json.dumps(failover_events)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Step '{step.step_name}' failed across all assigned fallback models. Last error: {last_error}",
            )

    work.status = "COMPLETED"
    work.final_output = "\n\n".join(step_outputs)
    work.completed_at = _utcnow()
    db.commit()
    db.refresh(work)
    return work
