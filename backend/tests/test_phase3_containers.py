"""Phase 3 tests: Boxed Model Containers, Dynamic Mode Selection, Study-Approval Flow, and Tool Firewall."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.rate_limit import rate_limiter
from tests.test_phase1_phase2 import (
    _SimulatedClock,
    _login_full,
    _register_and_enable_mfa,
    _totp_now,
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)


def _setup_authenticated_user_with_vault(client: TestClient):
    users = load_json("users.json")
    keys_data = load_json("api_keys.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()

    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        access_token, _ = _login_full(client, alice, secret, clock)
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Device-Fingerprint": alice["device_fingerprint"],
        }
        unlock = client.post("/vault/unlock", headers=headers, json={"password": alice["password"]})
        assert unlock.status_code == 200

        clock.advance(31)
        mock_key_req = keys_data["sample_keys"][0]
        add_key = client.post(
            "/vault/keys",
            headers=headers,
            json={**mock_key_req, "totp_code": _totp_now(secret, clock)},
        )
        assert add_key.status_code == 200
        return headers, add_key.json()["id"]


def test_starter_templates_and_private_cloud_blocked(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    containers_data = load_json("containers.json")

    tpl = client.get("/containers/templates", headers=headers)
    assert tpl.status_code == 200
    assert "private_code_assistant" in tpl.json()
    assert "creative_cloud_writer" in tpl.json()

    bad = client.post("/containers", headers=headers, json=containers_data["invalid_private_cloud_container"])
    assert bad.status_code == 400


def test_dynamic_container_modes_redaction_and_study_approval_flow(client: TestClient):
    headers, mock_key_id = _setup_authenticated_user_with_vault(client)
    containers_data = load_json("containers.json")
    tasks_data = load_json("requirements_tasks.json")

    # Create local private container + cloud mock container linked to Vault key
    local_cfg = containers_data["valid_containers"][0]
    r_local = client.post("/containers", headers=headers, json=local_cfg)
    assert r_local.status_code == 200

    cloud_cfg = {**containers_data["valid_containers"][1], "api_key_id": mock_key_id}
    r_cloud = client.post("/containers", headers=headers, json=cloud_cfg)
    assert r_cloud.status_code == 200

    # 1. Critical value + secrets -> strict_manual + pre-flight redaction
    crit = tasks_data["critical_with_secrets"]
    q1 = client.post(
        "/containers/instructions",
        headers=headers,
        json={"container_id": local_cfg["container_id"], **crit},
    )
    assert q1.status_code == 200
    card1 = q1.json()
    assert card1["recommended_mode"] == "strict_manual"
    assert card1["redactions_count"] == 2
    assert "[REDACTED_API_KEY]" in card1["sanitized_instruction"]
    assert "[REDACTED_EMAIL]" in card1["sanitized_instruction"]
    assert "sk-proj-SECRET1234567890ABCDEF" not in card1["sanitized_instruction"]

    # Cannot approve without studied_confirmed=True
    unstudied = client.post(
        f"/containers/instructions/{card1['instruction_id']}/approve",
        headers=headers,
        json={"studied_confirmed": False, "approved": True},
    )
    assert unstudied.status_code == 400

    # User studies, edits, approves, and submits -> executes in local sandbox
    exec1 = client.post(
        f"/containers/instructions/{card1['instruction_id']}/approve",
        headers=headers,
        json={
            "studied_confirmed": True,
            "approved": True,
            "edited_instruction": "Inspect auth middleware cleanly without any secrets.",
            "reviewer_notes": "Studied requirements and removed secret references.",
        },
    )
    assert exec1.status_code == 200
    assert exec1.json()["status"] == "COMPLETED"
    assert "Local Sandbox" in exec1.json()["output_text"]

    # 2. High value -> staged_review, user rejects -> REJECTED without running
    high_task = tasks_data["high_value_staged"]
    q2 = client.post(
        "/containers/instructions",
        headers=headers,
        json={"container_id": cloud_cfg["container_id"], **high_task},
    )
    assert q2.status_code == 200
    card2 = q2.json()
    assert card2["recommended_mode"] == "staged_review"

    rej2 = client.post(
        f"/containers/instructions/{card2['instruction_id']}/approve",
        headers=headers,
        json={"studied_confirmed": True, "approved": False, "reviewer_notes": "Needs more detail."},
    )
    assert rej2.status_code == 200
    assert rej2.json()["status"] == "REJECTED"
    assert rej2.json()["output_text"] is None

    # 3. Low value + high quality + small public -> auto_monitored, approved -> runs via Phase 2 JIT Proxy
    low_task = tasks_data["low_value_auto_monitored"]
    q3 = client.post(
        "/containers/instructions",
        headers=headers,
        json={"container_id": cloud_cfg["container_id"], **low_task},
    )
    assert q3.status_code == 200
    card3 = q3.json()
    assert card3["recommended_mode"] == "auto_monitored"

    rate_limiter.reset()
    exec3 = client.post(
        f"/containers/instructions/{card3['instruction_id']}/approve",
        headers=headers,
        json={"studied_confirmed": True, "approved": True},
    )
    assert exec3.status_code == 200
    assert exec3.json()["status"] == "COMPLETED"
    assert "[Mock ctr-mock-writer-01]" in exec3.json()["output_text"]


def test_tool_firewall_and_container_budget_cap(client: TestClient):
    headers, mock_key_id = _setup_authenticated_user_with_vault(client)
    containers_data = load_json("containers.json")
    tasks_data = load_json("requirements_tasks.json")

    cloud_cfg = {**containers_data["valid_containers"][1], "api_key_id": mock_key_id}
    assert client.post("/containers", headers=headers, json=cloud_cfg).status_code == 200

    # Tool firewall blocks shell_exec
    fw = client.post(
        "/containers/instructions",
        headers=headers,
        json={"container_id": cloud_cfg["container_id"], **tasks_data["firewall_violation"]},
    )
    assert fw.status_code == 403

    # Budget cap stops run > $0.05
    rate_limiter.reset()
    over = client.post(
        "/containers/instructions",
        headers=headers,
        json={"container_id": cloud_cfg["container_id"], **tasks_data["budget_exceeded"]},
    )
    assert over.status_code == 200
    inst_id = over.json()["instruction_id"]

    blocked_budget = client.post(
        f"/containers/instructions/{inst_id}/approve",
        headers=headers,
        json={"studied_confirmed": True, "approved": True},
    )
    assert blocked_budget.status_code == 402
