"""Phase 8 Merge Brain — Conflict Resolution, Quality Gate, Packaging, and Final Verifier."""

import json
import re

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import write_audit_log
from app.db.models import BusMessage, MergedPackage, User
from app.merger.schemas import MergeAssembleRequest
from app.verifier.service import verify_and_record_output

_PLACEHOLDER_PATTERN = re.compile(r"\b(TODO|FIXME|LOREM\s+IPSUM|INSERT_HERE|TBD)\b", re.IGNORECASE)
_FOLDER_MAP = {
    "code": "/code",
    "writing": "/content",
    "research": "/content",
    "analysis": "/content",
    "creative": "/assets",
    "qa": "/qa",
}


def assemble_and_verify_package(
    db: Session,
    user: User,
    req: MergeAssembleRequest,
    ip_address: str,
) -> MergedPackage:
    """Collect deliverables (or bus messages), resolve conflicts, run Quality Gate + Verifier."""
    items = [d.model_dump() for d in req.deliverables]

    # Pull from Phase 7 Controlled Bus if run_id is provided and deliverables list is empty
    if req.run_id and not items:
        bus_msgs = (
            db.query(BusMessage)
            .filter(BusMessage.user_id == user.id, BusMessage.run_id == req.run_id)
            .order_by(BusMessage.created_at.asc())
            .all()
        )
        for m in bus_msgs:
            items.append(
                {
                    "group_type": "writing",
                    "filename": f"{m.topic}_{m.sender_group_id}.md",
                    "content": m.payload_sanitized,
                    "metadata": {"bus_message_id": m.id, "topic": m.topic},
                }
            )

    if not items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No deliverables provided or found on the Message Bus for this run_id.",
        )

    conflicts: list[dict] = []
    score = 100
    manifest: dict[str, list[dict]] = {"/code": [], "/content": [], "/assets": [], "/qa": []}

    # 1. Placeholder & completeness check
    for item in items:
        if _PLACEHOLDER_PATTERN.search(item["content"]):
            score -= 25
            conflicts.append(
                {
                    "type": "placeholder_detected",
                    "file": item["filename"],
                    "resolution": "Flagged for review — incomplete placeholder text found.",
                }
            )

    # 2. Brand / CTA consistency check across deliverables
    if req.expected_brand_name:
        brand_lower = req.expected_brand_name.lower()
        for item in items:
            if item["group_type"] in {"writing", "code"} and brand_lower not in item["content"].lower():
                score -= 10
                conflicts.append(
                    {
                        "type": "brand_name_missing",
                        "file": item["filename"],
                        "expected": req.expected_brand_name,
                        "resolution": f"Auto-prepended brand header '{req.expected_brand_name}' (Writing/Brand rule).",
                    }
                )
                item["content"] = f"<!-- Brand: {req.expected_brand_name} -->\n" + item["content"]

    # 3. CTA mismatch resolution (Writing group wins over Code group for copy)
    writing_ctas = [i["metadata"].get("cta") for i in items if i["group_type"] == "writing" and i["metadata"].get("cta")]
    if writing_ctas:
        canonical_cta = writing_ctas[0]
        for item in items:
            code_cta = item["metadata"].get("cta")
            if item["group_type"] == "code" and code_cta and code_cta != canonical_cta:
                item["content"] = item["content"].replace(code_cta, canonical_cta)
                conflicts.append(
                    {
                        "type": "cta_mismatch",
                        "file": item["filename"],
                        "old_cta": code_cta,
                        "resolved_cta": canonical_cta,
                        "resolution": "Writing Group copy priority applied; Code CTA patched.",
                    }
                )

    score = max(0, score)
    quality_gate_passed = score >= 80

    # 4. Build Package Manifest & Summary
    summary_lines = [f"# {req.title}", "", f"- Consistency Score: **{score}/100**", f"- Deliverables: **{len(items)}**", ""]
    for item in items:
        folder = _FOLDER_MAP.get(item["group_type"], "/content")
        manifest.setdefault(folder, []).append(
            {"filename": item["filename"], "group_type": item["group_type"], "chars": len(item["content"])}
        )
        summary_lines.append(f"## {folder}/{item['filename']} ({item['group_type']})")
        summary_lines.append(item["content"])
        summary_lines.append("")

    summary_md = "\n".join(summary_lines)

    # 5. Final Phase 4 Verifier Pass on the assembled package
    vreport = verify_and_record_output(db=db, user=user, ip_address=ip_address, text=summary_md)
    if vreport.verdict == "BLOCK":
        pkg_status = "BLOCKED"
        summary_out = f"[BLOCKED BY VERIFIER report_id={vreport.id}]"
    elif not quality_gate_passed or vreport.verdict == "FLAG_FOR_REVIEW":
        pkg_status = "NEEDS_REVIEW"
        summary_out = summary_md
    else:
        pkg_status = "READY"
        summary_out = summary_md

    pkg = MergedPackage(
        user_id=user.id,
        run_id=req.run_id,
        title=req.title,
        consistency_score=score,
        quality_gate_passed=quality_gate_passed,
        conflicts_json=json.dumps(conflicts),
        package_manifest_json=json.dumps(manifest),
        summary_md=summary_out,
        verifier_report_id=vreport.id,
        status=pkg_status,
    )
    db.add(pkg)
    db.commit()
    db.refresh(pkg)

    write_audit_log(
        db,
        "merger_package_created",
        ip_address,
        user_id=user.id,
        metadata={"package_id": pkg.id, "status": pkg.status, "score": score, "conflicts": len(conflicts)},
    )
    return pkg


def get_package(db: Session, user: User, package_id: str) -> MergedPackage:
    pkg = db.query(MergedPackage).filter(MergedPackage.id == package_id, MergedPackage.user_id == user.id).first()
    if not pkg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Merged package not found.")
    return pkg
