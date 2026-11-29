"""FastAPI router for Phase 6 Orchestrator Brain."""

import json
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession
from app.orchestrator import schemas, service

router = APIRouter(prefix="/orchestrator", tags=["Phase 6: Orchestrator & Failover"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


@router.post("/works/run", response_model=schemas.OrchestratedWorkResponse)
def run_orchestrated_work(
    payload: schemas.CreateAndRunWorkRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("ai_proxy", user.id)
    work = service.create_and_run_work(db, user, payload, _client_ip(request))
    return schemas.OrchestratedWorkResponse(
        work_id=work.id,
        title=work.title,
        status=work.status,
        assigned_models_count=len(json.loads(work.assigned_container_ids_json)),
        completed_steps_count=work.completed_steps_count,
        total_steps=len(json.loads(work.steps_json)),
        checkpoint_summary=work.checkpoint_summary,
        failover_events=json.loads(work.failover_log_json),
        final_output=work.final_output,
    )
