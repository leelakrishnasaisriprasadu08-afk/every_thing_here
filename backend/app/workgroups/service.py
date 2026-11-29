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


def _run_single_group_task(user_id: str, run_id: str, task_data: dict, ip_address: str) -> tuple[str, str, bool]:
    """Run one group task in its own DB session (safe for concurrent asyncio.to_thread)."""
    with SessionLocal() as db:
        user = db.query(User).filter(User.id == user_id).first()
        group = _get_owned_group(db, user, task_data["group_id"])
        container = _get_owned_container(db, user, group.container_id)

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

        out = _execute_in_container(db, user, container, full_prompt, task_data["estimated_cost_usd"], ip_address)
        published = False
        if task_data.get("publish_topic"):
            publish_to_bus(db, user, run_id, group.id, task_data["publish_topic"], out, ip_address)
            published = True
        return group.id, out, published


async def run_parallel_workgroups(
    db: Session,
    user: User,
    req: ParallelGroupRunRequest,
    ip_address: str,
) -> dict:
    """Run non-QA work groups in parallel, then run QA groups after bus outputs land."""
    worker_tasks = []
    qa_tasks = []

    for t in req.tasks:
        grp = _get_owned_group(db, user, t.group_id)
        if grp.group_type == "qa":
            qa_tasks.append(t.model_dump())
        else:
            worker_tasks.append(t.model_dump())

    outputs: dict[str, str] = {}
    published_count = 0

    if worker_tasks:
        results = await asyncio.gather(
            *[asyncio.to_thread(_run_single_group_task, user.id, req.run_id, td, ip_address) for td in worker_tasks]
        )
        for gid, out, pub in results:
            outputs[gid] = out
            if pub:
                published_count += 1

    if qa_tasks:
        qa_results = await asyncio.gather(
            *[asyncio.to_thread(_run_single_group_task, user.id, req.run_id, td, ip_address) for td in qa_tasks]
        )
        for gid, out, pub in qa_results:
            outputs[gid] = out
            if pub:
                published_count += 1

    write_audit_log(
        db,
        "workgroups_parallel_run",
        ip_address,
        user_id=user.id,
        metadata={"run_id": req.run_id, "groups": list(outputs.keys())},
    )
    return {
        "run_id": req.run_id,
        "completed_groups": list(outputs.keys()),
        "bus_messages_published": published_count,
        "group_outputs": outputs,
    }
