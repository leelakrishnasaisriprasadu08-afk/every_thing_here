"""Phase 4 tests: Malicious File & Output Verifier (Magic Bytes, AST, Static Rules, Quarantine/Release)."""

import base64
from fastapi.testclient import TestClient

from tests.test_phase1_phase2 import (
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)
from tests.test_phase3_containers import _setup_authenticated_user_with_vault


def test_clean_code_and_valid_pdf_pass_with_signature(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    samples = load_json("verifier_samples.json")

    r_code = client.post("/verifier/scan", headers=headers, json={"text": samples["clean_python"]})
    assert r_code.status_code == 200
    body = r_code.json()
    assert body["verdict"] == "PASS"
    assert body["score"] == 100
    assert body["signature_hmac"] is not None
    assert body["released_content"] == samples["clean_python"]

    # Valid PDF header (%PDF-1.7)
    pdf_b64 = base64.b64encode(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n").decode("ascii")
    r_pdf = client.post(
        "/verifier/scan",
        headers=headers,
        json={"filename": "summary.pdf", "file_base64": pdf_b64},
    )
    assert r_pdf.status_code == 200
    assert r_pdf.json()["verdict"] == "PASS"


def test_polyglot_double_ext_traversal_and_svg_xss_blocked(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    samples = load_json("verifier_samples.json")

    # 1. Windows PE (MZ) disguised as .pdf
    fake_pdf_b64 = base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode").decode("ascii")
    r_poly = client.post(
        "/verifier/scan",
        headers=headers,
        json={"filename": "invoice.pdf", "file_base64": fake_pdf_b64},
    )
    assert r_poly.status_code == 200
    poly_body = r_poly.json()
    assert poly_body["verdict"] == "BLOCK"
    assert poly_body["released_content"] is None
    assert any(f["category"] == "polyglot_executable" for f in poly_body["findings"])

    # Cannot override a BLOCK verdict
    deny = client.post(
        f"/verifier/reports/{poly_body['report_id']}/release",
        headers=headers,
        json={"acknowledge_risk": True},
    )
    assert deny.status_code == 403

    # 2. Double extension + Path traversal
    txt_b64 = base64.b64encode(b"hello").decode("ascii")
    r_trav = client.post(
        "/verifier/scan",
        headers=headers,
        json={"filename": "../../etc/report.pdf.exe", "file_base64": txt_b64},
    )
    assert r_trav.status_code == 200
    assert r_trav.json()["verdict"] == "BLOCK"

    # 3. SVG XSS
    svg_b64 = base64.b64encode(samples["svg_xss_payload"].encode("utf-8")).decode("ascii")
    r_svg = client.post(
        "/verifier/scan",
        headers=headers,
        json={"filename": "logo.svg", "file_base64": svg_b64},
    )
    assert r_svg.status_code == 200
    assert r_svg.json()["verdict"] == "BLOCK"


def test_ast_shell_secret_and_flag_release_flow(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    samples = load_json("verifier_samples.json")

    # 1. Python AST eval() -> BLOCK
    r_ast = client.post("/verifier/scan", headers=headers, json={"text": samples["malicious_ast_python"]})
    assert r_ast.status_code == 200
    assert r_ast.json()["verdict"] == "BLOCK"

    # 2. Destructive shell + RCE -> BLOCK
    r_sh = client.post("/verifier/scan", headers=headers, json={"text": samples["malicious_shell"]})
    assert r_sh.status_code == 200
    assert r_sh.json()["verdict"] == "BLOCK"

    # 3. Leaked secret -> BLOCK
    r_sec = client.post("/verifier/scan", headers=headers, json={"text": samples["leaked_secret_text"]})
    assert r_sec.status_code == 200
    assert r_sec.json()["verdict"] == "BLOCK"

    # 4. Medium-risk Python (import socket -> score 80) -> FLAG_FOR_REVIEW -> user can release
    r_flag = client.post("/verifier/scan", headers=headers, json={"text": samples["medium_risk_python"]})
    assert r_flag.status_code == 200
    flag_body = r_flag.json()
    assert flag_body["verdict"] == "FLAG_FOR_REVIEW"
    assert flag_body["score"] == 80
    assert flag_body["released_content"] is None

    # Release after acknowledging risk
    rel = client.post(
        f"/verifier/reports/{flag_body['report_id']}/release",
        headers=headers,
        json={"acknowledge_risk": True},
    )
    assert rel.status_code == 200
    assert rel.json()["user_override_released"] is True
    assert rel.json()["signature_hmac"] is not None
    assert rel.json()["released_content"] == samples["medium_risk_python"]
