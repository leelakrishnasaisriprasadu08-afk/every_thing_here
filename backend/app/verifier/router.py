"""FastAPI router for Phase 4 Malicious File & Output Verifier."""

import json
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.database import get_db
from app.db.models import User, UserSession, VerifierReport
from app.verifier import schemas, service

router = APIRouter(prefix="/verifier", tags=["Phase 4: Malicious File & Output Verifier"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def _to_response(r: VerifierReport) -> schemas.VerifierReportResponse:
    is_released = r.verdict == "PASS" or r.user_override_released
    return schemas.VerifierReportResponse(
        report_id=r.id,
        content_type=r.content_type,
        score=r.score,
        verdict=r.verdict,
        findings=json.loads(r.findings_json),
        signature_hmac=r.signature_hmac,
        user_override_released=r.user_override_released,
        released_content=r.quarantined_content if is_released else None,
        created_at=r.created_at,
    )


@router.post("/scan", response_model=schemas.VerifierReportResponse)
def scan_output(
    payload: schemas.ScanRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    report = service.verify_and_record_output(
        db=db,
        user=user,
        ip_address=_client_ip(request),
        text=payload.text,
        filename=payload.filename,
        file_base64=payload.file_base64,
        container_id=payload.container_id,
    )
    return _to_response(report)


@router.get("/reports/{report_id}", response_model=schemas.VerifierReportResponse)
def get_verifier_report(
    report_id: str,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return _to_response(service.get_report(db, user, report_id))


@router.post("/reports/{report_id}/release", response_model=schemas.VerifierReportResponse)
def release_flagged_report(
    report_id: str,
    payload: schemas.ReleaseQuarantinedRequest,
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_user_and_session),
    db: Session = Depends(get_db),
):
    user, _ = auth
    rate_limiter.check("read", user.id)
    report = service.release_quarantined_report(db, user, report_id, payload.acknowledge_risk, _client_ip(request))
    return _to_response(report)
