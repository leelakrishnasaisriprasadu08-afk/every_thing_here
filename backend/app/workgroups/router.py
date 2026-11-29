"""FastAPI router for Phase 7 Work Groups & Controlled Message Bus."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession
from app.workgroups import schemas, service

router = APIRouter(prefix="/workgroups", tags=["Phase 7: Work Groups & Message Bus"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


@router.post("", response_model=schemas.WorkGroupResponse)
def create_group(
    payload: schemas.CreateWorkGroupRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    g = service.create_work_group(db, user, payload, _client_ip(request))
    return schemas.WorkGroupResponse(**service._to_group_dict(g))


@router.post("/bus/publish", response_model=schemas.BusMessageResponse)
def publish_bus(
    payload: schemas.PublishBusMessageRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    msg = service.publish_to_bus(
        db=db,
        user=user,
        run_id=payload.run_id,
        sender_group_id=payload.sender_group_id,
        topic=payload.topic,
        payload=payload.payload,
        ip_address=_client_ip(request),
    )
    return schemas.BusMessageResponse(
        id=msg.id,
        run_id=msg.run_id,
        sender_group_id=msg.sender_group_id,
        topic=msg.topic,
        payload_sanitized=msg.payload_sanitized,
        verifier_report_id=msg.verifier_report_id,
    )


@router.get("/bus/{run_id}/read", response_model=list[schemas.BusMessageResponse])
def read_bus(
    run_id: str,
    reader_group_id: str,
    topic: str,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    msgs = service.read_from_bus(db, user, run_id, reader_group_id, topic)
    return [
        schemas.BusMessageResponse(
            id=m.id,
            run_id=m.run_id,
            sender_group_id=m.sender_group_id,
            topic=m.topic,
            payload_sanitized=m.payload_sanitized,
            verifier_report_id=m.verifier_report_id,
        )
        for m in msgs
    ]


@router.post("/runs", response_model=schemas.ParallelGroupRunResponse)
async def run_groups_parallel(
    payload: schemas.ParallelGroupRunRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("ai_proxy", user.id)
    res = await service.run_parallel_workgroups(db, user, payload, _client_ip(request))
    return schemas.ParallelGroupRunResponse(**res)
