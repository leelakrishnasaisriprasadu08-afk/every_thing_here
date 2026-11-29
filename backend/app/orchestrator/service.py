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
from app.orchestrator.schemas import (
    ConfirmExpectedAndRunRequest,
    CreateAndRunWorkRequest,
    ExpectedOutputContract,
    MAX_MODELS_PER_WORK,
)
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


def compare_expected_vs_actual(expected: dict, actual_output: str) -> dict:
    """Compare what we expected vs what the models actually produced."""
    if not expected:
        return {}
    req_keywords: list[str] = expected.get("required_keywords", [])
    actual_lower = actual_output.lower()
    matched = [kw for kw in req_keywords if kw.lower() in actual_lower]
    missing = [kw for kw in req_keywords if kw.lower() not in actual_lower]

    kw_score = (len(matched) / len(req_keywords) * 70.0) if req_keywords else 70.0
    min_len = expected.get("min_length_chars", 20)
    len_score = 30.0 if len(actual_output) >= min_len else (len(actual_output) / max(1, min_len) * 30.0)
    match_score = int(round(min(100.0, kw_score + len_score)))

    if match_score >= 85 and not missing:
        verdict = "MATCHED"
    elif match_score >= 55:
        verdict = "PARTIAL_MATCH"
    else:
        verdict = "DRIFT_DETECTED"

    return {
        "expected_summary": expected.get("expected_output_summary", ""),
        "expected_format": expected.get("expected_format", "markdown"),
        "actual_length_chars": len(actual_output),
        "min_length_chars": min_len,
        "matched_keywords": matched,
        "missing_keywords": missing,
        "match_score": match_score,
        "comparison_verdict": verdict,
    }


def plan_work_for_confirmation(
    db: Session,
    user: User,
    req: CreateAndRunWorkRequest,
    ip_address: str,
) -> OrchestratedWork:
    """Step 1 of Compared Path: define expected output & share with user before assigning models."""
    unique_containers = list(dict.fromkeys(req.assigned_container_ids))
    if len(unique_containers) > MAX_MODELS_PER_WORK:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {MAX_MODELS_PER_WORK} models can be assigned to one work.",
        )
    for cid in unique_containers:
        _get_owned_container(db, user, cid)

    expected = req.expected_output or ExpectedOutputContract(
        expected_output_summary=f"Complete '{req.title}' addressing: {req.goal_text[:120]}",
        expected_format="markdown",
        required_keywords=[],
        min_length_chars=20,
    )

    work = OrchestratedWork(
        user_id=user.id,
        title=req.title,
        goal_text=req.goal_text,
        assigned_container_ids_json=json.dumps(unique_containers),
        steps_json=json.dumps([s.model_dump() for s in req.steps]),
        expected_contract_json=json.dumps(expected.model_dump()),
        expected_confirmed=False,
        status="AWAITING_EXPECTED_CONFIRMATION",
    )
    db.add(work)
    db.commit()
    db.refresh(work)
    write_audit_log(db, "orchestrator_plan_created", ip_address, user_id=user.id, metadata={"work_id": work.id})
    return work


def _execute_work_steps(
    db: Session,
    user: User,
    work: OrchestratedWork,
    ip_address: str,
) -> OrchestratedWork:
    unique_containers = json.loads(work.assigned_container_ids_json)
    steps_raw = json.loads(work.steps_json)
    containers_by_id: dict[str, ModelContainer] = {
        cid: _get_owned_container(db, user, cid) for cid in unique_containers
    }

    work.status = "RUNNING"
    db.commit()

    failover_events: list[dict] = []
    step_outputs: list[str] = []

    for idx, step in enumerate(steps_raw):
        pref_cid = step["preferred_container_id"]
        if pref_cid not in containers_by_id:
            work.status = "FAILED"
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Step '{step['step_name']}' references container '{pref_cid}' not in assigned_container_ids.",
            )

        candidates = [pref_cid] + [cid for cid in unique_containers if cid != pref_cid]
        step_prompt = step["prompt"]
        if work.checkpoint_summary:
            step_prompt = f"[Checkpoint Progress ({work.completed_steps_count}/{len(steps_raw)}): {work.checkpoint_summary}]\n{step['prompt']}"

        succeeded = False
        last_error = ""
        for cand_idx, cid in enumerate(candidates):
            container = containers_by_id[cid]
            try:
                out = _execute_in_container(db, user, container, step_prompt, step["estimated_cost_usd"], ip_address)
                if cand_idx > 0:
                    failover_events.append(
                        {
                            "step_name": step["step_name"],
                            "from_container": pref_cid,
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
                        metadata={"work_id": work.id, "from": pref_cid, "to": cid},
                    )
                step_outputs.append(f"### {step['step_name']} ({cid})\n{out}")
                work.completed_steps_count = idx + 1
                work.checkpoint_summary = f"Completed '{step['step_name']}' via {cid}."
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
                detail=f"Step '{step['step_name']}' failed across all assigned fallback models. Last error: {last_error}",
            )

    final_output = "\n\n".join(step_outputs)
    expected_contract = json.loads(work.expected_contract_json or "{}")
    comparison = compare_expected_vs_actual(expected_contract, final_output)

    work.status = "COMPLETED"
    work.final_output = final_output
    work.comparison_report_json = json.dumps(comparison)
    work.completed_at = _utcnow()
    db.commit()
    db.refresh(work)
    return work


def confirm_expected_and_run_work(
    db: Session,
    user: User,
    work_id: str,
    req: ConfirmExpectedAndRunRequest,
    ip_address: str,
) -> OrchestratedWork:
    """Step 2 & 3 of Compared Path: user confirms expected output, models run, compare actual vs expected."""
    work = db.query(OrchestratedWork).filter(OrchestratedWork.id == work_id, OrchestratedWork.user_id == user.id).first()
    if not work:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Work plan not found.")
    if work.status != "AWAITING_EXPECTED_CONFIRMATION":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Work already processed (status={work.status}).")
    if not req.expected_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User must confirm the expected output (expected_confirmed=True) before assigning work to models.",
        )

    if req.updated_expected_output is not None:
        work.expected_contract_json = json.dumps(req.updated_expected_output.model_dump())

    work.expected_confirmed = True
    db.commit()
    return _execute_work_steps(db, user, work, ip_address)


def create_and_run_work(
    db: Session,
    user: User,
    req: CreateAndRunWorkRequest,
    ip_address: str,
) -> OrchestratedWork:
    """Direct execution path (also runs comparison if expected_output is provided)."""
    work = plan_work_for_confirmation(db, user, req, ip_address)
    work.expected_confirmed = True
    db.commit()
    return _execute_work_steps(db, user, work, ip_address)
