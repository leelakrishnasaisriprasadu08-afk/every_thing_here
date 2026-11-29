"""FastAPI router for Phase 8 Merge Brain & Output Packaging."""

import json
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import MergedPackage, User, UserSession
from app.merger import schemas, service

router = APIRouter(prefix="/merger", tags=["Phase 8: Merge Brain & Packaging"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def _to_response(p: MergedPackage) -> schemas.MergePackageResponse:
    return schemas.MergePackageResponse(
        package_id=p.id,
        title=p.title,
        status=p.status,
        consistency_score=p.consistency_score,
        quality_gate_passed=p.quality_gate_passed,
        conflicts=json.loads(p.conflicts_json),
        package_manifest=json.loads(p.package_manifest_json),
        summary_md=p.summary_md,
        verifier_report_id=p.verifier_report_id,
    )


@router.post("/assemble", response_model=schemas.MergePackageResponse)
def assemble_package(
    payload: schemas.MergeAssembleRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    pkg = service.assemble_and_verify_package(db, user, payload, _client_ip(request))
    return _to_response(pkg)


@router.get("/packages/{package_id}", response_model=schemas.MergePackageResponse)
def get_merged_package(
    package_id: str,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return _to_response(service.get_package(db, user, package_id))
