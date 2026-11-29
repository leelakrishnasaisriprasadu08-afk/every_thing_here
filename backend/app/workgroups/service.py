"""Phase 7 Work Groups & Controlled Message Bus Service."""

import asyncio
import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import write_audit_log
from app.containers.redactor import sanitize_instruction
from app.containers.service import _get_owned_container
from app.db.database import SessionLocal
from app.db.models import BusMessage, User, WorkGroup
from app.orchestrator.service import _execute_in_container
from app.verifier.service import verify_and_record_output
from app.workgroups.resource_guard import get_available_ram_mb, local_ram_guard
from app.workgroups.schemas import CreateWorkGroupRequest, ParallelGroupRunRequest


def _to_group_dict(g: WorkGroup) -> dict:
    return {
        "id": g.id,
        "name": g.name,
        "group_type": g.group_type,
        "container_id": g.container_id,
        "publishes": json.loads(g.publishes_json),
        "subscribes": json.loads(g.subscribes_json),
        "is_active": g.is_active,
    }


def create_work_group(db: Session, user: User, req: CreateWorkGroupRequest, ip_address: str) -> WorkGroup:
    _get_owned_container(db, user, req.container_id)
    if db.query(WorkGroup).filter(WorkGroup.id == req.group_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="WorkGroup ID already exists.")

    group = WorkGroup(
        id=req.group_id,
        user_id=user.id,
        name=req.name,
        group_type=req.group_type,
        container_id=req.container_id,
        publishes_json=json.dumps(req.publishes),
        subscribes_json=json.dumps(req.subscribes),
    )
    db.add(group)
    db.commit()
    db.refresh(group)
    write_audit_log(db, "workgroup_created", ip_address, user_id=user.id, metadata={"group_id": group.id})
    return group


def _get_owned_group(db: Session, user: User, group_id: str) -> WorkGroup:
    g = db.query(WorkGroup).filter(WorkGroup.id == group_id, WorkGroup.user_id == user.id, WorkGroup.is_active.is_(True)).first()
    if not g:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"WorkGroup '{group_id}' not found.")
    return g


def publish_to_bus(
    db: Session,
    user: User,
    run_id: str,
    sender_group_id: str,
    topic: str,
    payload: str,
    ip_address: str,
) -> BusMessage:
    """Publish a message to the Controlled Bus (Pub/Sub contract + Redactor + Verifier)."""
    group = _get_owned_group(db, user, sender_group_id)
    allowed_publishes = set(json.loads(group.publishes_json))
    if topic not in allowed_publishes:
        write_audit_log(
            db,
            "bus_publish_denied",
            ip_address,
            user_id=user.id,
            metadata={"group_id": sender_group_id, "topic": topic},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Group '{sender_group_id}' is not allowed to publish to topic '{topic}'.",
        )

    sanitized, _ = sanitize_instruction(payload)
    report = verify_and_record_output(db=db, user=user, ip_address=ip_address, text=sanitized, container_id=group.container_id)
    if report.verdict == "BLOCK":
        write_audit_log(
            db,
            "bus_poisoning_blocked",
            ip_address,
            user_id=user.id,
            metadata={"group_id": sender_group_id, "topic": topic, "report_id": report.id},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Bus message blocked by Phase 4 Verifier (report_id={report.id}).",
        )

    msg = BusMessage(
        user_id=user.id,
        run_id=run_id,
        sender_group_id=sender_group_id,
        topic=topic,
        payload_sanitized=sanitized,
        verifier_report_id=report.id,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return msg


def read_from_bus(db: Session, user: User, run_id: str, reader_group_id: str, topic: str) -> list[BusMessage]:
    """Read messages for a topic, enforcing the group's subscribe contract."""
    group = _get_owned_group(db, user, reader_group_id)
    allowed_subscribes = set(json.loads(group.subscribes_json))
    if topic not in allowed_subscribes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Group '{reader_group_id}' is not subscribed to topic '{topic}'.",
        )
    return (
        db.query(BusMessage)
        .filter(BusMessage.user_id == user.id, BusMessage.run_id == run_id, BusMessage.topic == topic)
        .order_by(BusMessage.created_at.asc())
        .all()
    )


def _run_single_group_task(user_id: str, run_id: str, task_data: dict, ip_address: str) -> tuple[str, str, bool, str | None]:
    """Run one group task in its own DB session with RAM-aware local gating."""
    with SessionLocal() as db:
        user = db.query(User).filter(User.id == user_id).first()
        group = _get_owned_group(db, user, task_data["group_id"])
        container = _get_owned_container(db, user, group.container_id)
        overflow_note: str | None = None

        # Inject any subscribed bus context already published in this run
        sub_topics = json.loads(group.subscribes_json)
        bus_context_parts: list[str] = []
        for t in sub_topics:
            msgs = (
                db.query(BusMessage)
                .filter(BusMessage.user_id == user.id, BusMessage.run_id == run_id, BusMessage.topic == t)
                .all()
            )
            for m in msgs:
                bus_context_parts.append(f"[{t} from {m.sender_group_id}]: {m.payload_sanitized}")

        full_prompt = task_data["prompt"]
        if bus_context_parts:
            full_prompt = "Shared Bus Context:\n" + "\n".join(bus_context_parts) + "\n\nTask:\n" + full_prompt

        # RAM-Aware Scheduling:
        # - Cloud containers run freely in parallel (zero local RAM).
        # - Local containers check available RAM; if tight & public_only & overflow provided -> overflow to cloud.
        # - If full_private, NEVER overflow to cloud; acquire bounded local RAM semaphore.
        target_container = container
        if container.is_local:
            avail_mb = get_available_ram_mb()
            if (
                avail_mb < task_data.get("min_local_ram_mb", 2048)
                and container.privacy_level == "public_only"
                and task_data.get("overflow_cloud_container_id")
            ):
                target_container = _get_owned_container(db, user, task_data["overflow_cloud_container_id"])
                overflow_note = f"{group.id}: local RAM {avail_mb}MB < {task_data['min_local_ram_mb']}MB -> overflowed to {target_container.id}"

        if target_container.is_local:
            with local_ram_guard.acquire_local_slot():
                out = _execute_in_container(db, user, target_container, full_prompt, task_data["estimated_cost_usd"], ip_address)
        else:
            out = _execute_in_container(db, user, target_container, full_prompt, task_data["estimated_cost_usd"], ip_address)

        published = False
        if task_data.get("publish_topic"):
            publish_to_bus(db, user, run_id, group.id, task_data["publish_topic"], out, ip_address)
            published = True
        return group.id, out, published, overflow_note


async def run_parallel_workgroups(
    db: Session,
    user: User,
    req: ParallelGroupRunRequest,
    ip_address: str,
) -> dict:
    """Run non-QA work groups with model-affinity batching, then run QA groups."""
    worker_tasks = []
    qa_tasks = []

    for t in req.tasks:
        grp = _get_owned_group(db, user, t.group_id)
        ctr = _get_owned_container(db, user, grp.container_id)
        td = t.model_dump()
        td["_affinity_key"] = (1 if ctr.is_local else 0, ctr.model_name)
        if grp.group_type == "qa":
            qa_tasks.append(td)
        else:
            worker_tasks.append(td)

    # Model-affinity batching: run cloud first/concurrently, group same local model back-to-back
    worker_tasks.sort(key=lambda d: d["_affinity_key"])

    outputs: dict[str, str] = {}
    published_count = 0
    overflow_events: list[str] = []

    if worker_tasks:
        results = await asyncio.gather(
            *[asyncio.to_thread(_run_single_group_task, user.id, req.run_id, td, ip_address) for td in worker_tasks]
        )
        for gid, out, pub, ov in results:
            outputs[gid] = out
            if pub:
                published_count += 1
            if ov:
                overflow_events.append(ov)

    if qa_tasks:
        qa_results = await asyncio.gather(
            *[asyncio.to_thread(_run_single_group_task, user.id, req.run_id, td, ip_address) for td in qa_tasks]
        )
        for gid, out, pub, ov in qa_results:
            outputs[gid] = out
            if pub:
                published_count += 1
            if ov:
                overflow_events.append(ov)

    write_audit_log(
        db,
        "workgroups_parallel_run",
        ip_address,
        user_id=user.id,
        metadata={"run_id": req.run_id, "groups": list(outputs.keys()), "overflows": overflow_events},
    )
    return {
        "run_id": req.run_id,
        "completed_groups": list(outputs.keys()),
        "bus_messages_published": published_count,
        "group_outputs": outputs,
        "ram_scheduler": {
            "available_ram_mb": get_available_ram_mb(),
            "max_local_slots": local_ram_guard.max_slots,
            "overflow_events": overflow_events,
        },
    }
