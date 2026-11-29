"""Phase 4 Verifier Service — Persistence, HMAC Signing, Quarantine, and Release."""

import base64
import hashlib
import hmac
import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import write_audit_log
from app.core.config import settings
from app.db.models import User, VerifierReport
from app.verifier.scanner import run_verifier


def _sign_clean_output(report_id: str, content: str) -> str:
    msg = f"{report_id}:{hashlib.sha256(content.encode('utf-8')).hexdigest()}".encode("utf-8")
    return hmac.new(settings.JWT_SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_and_record_output(
    db: Session,
    user: User,
    ip_address: str,
    text: str | None = None,
    filename: str | None = None,
    file_base64: str | None = None,
    container_id: str | None = None,
    instruction_id: str | None = None,
) -> VerifierReport:
    """Run the 5-stage Verifier pipeline and persist an immutable VerifierReport."""
    file_bytes: bytes | None = None
    if file_base64 is not None:
        try:
            file_bytes = base64.b64decode(file_base64, validate=True)
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid base64 file payload.")

    if text is None and (filename is None or file_bytes is None):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provide 'text' or both 'filename' and 'file_base64'.")

    result = run_verifier(text=text, filename=filename, file_bytes=file_bytes)
    raw_content = text if text is not None else f"[FILE:{filename} size={len(file_bytes or b'')} bytes]"

    report = VerifierReport(
        user_id=user.id,
        container_id=container_id,
        instruction_id=instruction_id,
        content_type=result["content_type"],
        score=result["score"],
        verdict=result["verdict"],
        findings_json=json.dumps(result["findings"]),
        quarantined_content=raw_content,
    )
    db.add(report)
    db.flush()

    if report.verdict == "PASS":
        report.signature_hmac = _sign_clean_output(report.id, raw_content)

    db.commit()
    db.refresh(report)

    write_audit_log(
        db,
        f"verifier_{report.verdict.lower()}",
        ip_address,
        user_id=user.id,
        metadata={
            "report_id": report.id,
            "score": report.score,
            "content_type": report.content_type,
            "findings_count": len(result["findings"]),
        },
    )
    return report


def get_report(db: Session, user: User, report_id: str) -> VerifierReport:
    report = db.query(VerifierReport).filter(VerifierReport.id == report_id, VerifierReport.user_id == user.id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verifier report not found.")
    return report


def release_quarantined_report(
    db: Session,
    user: User,
    report_id: str,
    acknowledge_risk: bool,
    ip_address: str,
) -> VerifierReport:
    """Allow user to release a FLAG_FOR_REVIEW item after acknowledging risk.

    Critical BLOCK items can NEVER be overridden.
    """
    report = get_report(db, user, report_id)
    if report.verdict == "BLOCK":
        write_audit_log(db, "verifier_block_override_denied", ip_address, user_id=user.id, metadata={"report_id": report.id})
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Critical BLOCK verdict cannot be overridden. Content remains quarantined.",
        )
    if not acknowledge_risk:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must set acknowledge_risk=True to release a flagged item.",
        )

    if report.verdict == "FLAG_FOR_REVIEW" and not report.user_override_released:
        report.user_override_released = True
        report.signature_hmac = _sign_clean_output(report.id, report.quarantined_content or "")
        db.commit()
        db.refresh(report)
        write_audit_log(db, "verifier_flag_released", ip_address, user_id=user.id, metadata={"report_id": report.id})

    return report
