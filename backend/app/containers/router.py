"""FastAPI router for Phase 3 Boxed Model Containers & User Control Plane."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.containers import schemas, service
from app.containers.templates import STARTER_TEMPLATES
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession

router = APIRouter(prefix="/containers", tags=["Phase 3: Model Containers & Control Plane"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


@router.get("/templates")
def list_templates(auth: tuple[User, UserSession] = Depends(get_current_user_and_session)):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return STARTER_TEMPLATES


@router.post("", response_model=schemas.ContainerResponse)
def create_container(
    payload: schemas.CreateContainerRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    c = service.create_container(db, user, payload, _client_ip(request))
    return schemas.ContainerResponse(**service._to_container_dict(c))


@router.get("", response_model=list[schemas.ContainerResponse])
def list_containers(
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return service.list_user_containers(db, user)


@router.post("/instructions", response_model=schemas.StudyCardResponse)
def submit_instruction(
    payload: schemas.SubmitInstructionRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    inst, _ = service.submit_instruction_for_review(db, user, payload, _client_ip(request))
    return schemas.StudyCardResponse(**service.get_study_card(db, user, inst.id))


@router.get("/instructions/{instruction_id}/study", response_model=schemas.StudyCardResponse)
def get_instruction_study_card(
    instruction_id: str,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return schemas.StudyCardResponse(**service.get_study_card(db, user, instruction_id))


@router.post("/instructions/{instruction_id}/approve", response_model=schemas.InstructionExecutionResponse)
def approve_and_submit(
    instruction_id: str,
    payload: schemas.ApproveAndSubmitRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("ai_proxy", user.id)
    inst = service.approve_and_submit_instruction(db, user, instruction_id, payload, _client_ip(request))
    return schemas.InstructionExecutionResponse(
        instruction_id=inst.id,
        container_id=inst.container_id,
        status=inst.status,
        recommended_mode=inst.recommended_mode,
        output_text=inst.output_text,
        error_message=inst.error_message,
    )
