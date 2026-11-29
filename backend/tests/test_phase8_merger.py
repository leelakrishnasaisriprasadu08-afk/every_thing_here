"""Phase 8 tests: Merge Brain, CTA Conflict Resolution, Quality Gate, and Final Verifier."""

from fastapi.testclient import TestClient

from tests.test_phase1_phase2 import (
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)
from tests.test_phase3_containers import _setup_authenticated_user_with_vault


def test_merger_conflict_resolution_quality_gate_and_verifier_block(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    samples = load_json("merger_samples.json")

    # 1. CTA mismatch resolved in favor of Writing Group -> READY
    r_ok = client.post(
        "/merger/assemble",
        headers=headers,
        json={
            "title": "VaultSync Landing Package",
            "expected_brand_name": "VaultSync",
            "deliverables": samples["cta_conflict_deliverables"],
        },
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["status"] == "READY"
    assert body["quality_gate_passed"] is True
    assert any(c["type"] == "cta_mismatch" for c in body["conflicts"])
    assert "Get Started Free" in body["summary_md"]
    assert "Sign Up" not in body["summary_md"]
    assert body["verifier_report_id"] is not None

    # Fetch persisted package
    fetched = client.get(f"/merger/packages/{body['package_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["package_id"] == body["package_id"]

    # 2. Placeholder text -> NEEDS_REVIEW (score 75 < 80)
    r_inc = client.post(
        "/merger/assemble",
        headers=headers,
        json={
            "title": "Incomplete Draft",
            "expected_brand_name": "VaultSync",
            "deliverables": samples["incomplete_placeholder_deliverables"],
        },
    )
    assert r_inc.status_code == 200
    assert r_inc.json()["status"] == "NEEDS_REVIEW"
    assert r_inc.json()["quality_gate_passed"] is False

    # 3. Malicious output -> Final Verifier sets status BLOCKED
    r_mal = client.post(
        "/merger/assemble",
        headers=headers,
        json={
            "title": "Malicious Package",
            "deliverables": samples["malicious_deliverables"],
        },
    )
    assert r_mal.status_code == 200
    assert r_mal.json()["status"] == "BLOCKED"
    assert "BLOCKED BY VERIFIER" in r_mal.json()["summary_md"]
