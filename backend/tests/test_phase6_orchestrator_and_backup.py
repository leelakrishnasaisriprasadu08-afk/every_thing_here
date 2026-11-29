"""Phase 6 tests: Blind Vault Keys, Cost Graph, 12-Model Cap, Failover Handoff, and Encrypted Backup."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.rate_limit import rate_limiter
from app.db.database import SessionLocal
from app.db.models import ModelContainer
from tests.test_phase1_phase2 import (
    _SimulatedClock,
    _login_full,
    _register_and_enable_mfa,
    _totp_now,
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)


def test_blind_vault_key_cost_graph_failover_and_backup(client: TestClient):
    users = load_json("users.json")
    work_data = load_json("orchestrator_failover.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()

    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        access_token, _ = _login_full(client, alice, secret, clock)
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Device-Fingerprint": alice["device_fingerprint"],
        }

        assert client.post("/vault/unlock", headers=headers, json={"password": alice["password"]}).status_code == 200

        # Add a mock key with a tight $0.01 cap so Step 2 hits the limit!
        clock.advance(31)
        raw_secret = "mock-super-secret-key-999999"
        add_key = client.post(
            "/vault/keys",
            headers=headers,
            json={
                "provider": "mock",
                "label": "Tight Cap Mock Key",
                "raw_api_key": raw_secret,
                "monthly_cap_usd": 0.01,
                "totp_code": _totp_now(secret, clock),
                "allowed_container_ids": ["ctr-primary-limited"],
            },
        )
        assert add_key.status_code == 200
        key_id = add_key.json()["id"]

        # 1. Blind Vault check: key_masked must be BACKEND_ONLY_HIDDEN (no prefix/suffix visible!)
        listed = client.get("/vault/keys", headers=headers)
        assert listed.status_code == 200
        assert listed.json()[0]["key_masked"] == "BACKEND_ONLY_HIDDEN"
        assert "mock-super" not in listed.text
        assert "999999" not in listed.text

        # Create primary cloud container + local offline fallback container
        assert client.post(
            "/containers",
            headers=headers,
            json={
                "container_id": "ctr-primary-limited",
                "display_name": "Primary Cloud Mock",
                "provider": "mock",
                "model_name": "mock-gpt4o",
                "is_local": False,
                "api_key_id": key_id,
                "privacy_level": "public_only",
                "max_cost_usd_per_run": 0.05,
            },
        ).status_code == 200

        assert client.post(
            "/containers",
            headers=headers,
            json={
                "container_id": "ctr-local-fallback",
                "display_name": "Offline Local Fallback",
                "provider": "ollama",
                "model_name": "llama3.2",
                "is_local": True,
                "privacy_level": "full_private",
                "max_cost_usd_per_run": 0.0,
            },
        ).status_code == 200

        # 2. Max 12 models per work enforcement (13 -> rejected)
        too_many = client.post(
            "/orchestrator/works/run",
            headers=headers,
            json={
                "title": "Too Many Models",
                "goal_text": "Should fail validation with 13 models.",
                "assigned_container_ids": [f"ctr-m-{i}" for i in range(13)],
                "steps": [
                    {
                        "step_name": "Step 1",
                        "preferred_container_id": "ctr-m-0",
                        "prompt": "Hello world",
                    }
                ],
            },
        )
        assert too_many.status_code in (400, 422)

        # 3. Mid-progress Failover Handoff: Step 1 ($0.008) succeeds on primary,
        #    Step 2 ($0.008 -> total $0.016 > $0.01 cap) transfers progress to ctr-local-fallback!
        rate_limiter.reset()
        work_res = client.post(
            "/orchestrator/works/run",
            headers=headers,
            json={
                "title": work_data["work_title"],
                "goal_text": work_data["goal_text"],
                "assigned_container_ids": ["ctr-primary-limited", "ctr-local-fallback"],
                "steps": [
                    {
                        "preferred_container_id": "ctr-primary-limited",
                        **work_data["step_1"],
                    },
                    {
                        "preferred_container_id": "ctr-primary-limited",
                        **work_data["step_2_hits_limit"],
                    },
                ],
            },
        )
        assert work_res.status_code == 200
        wbody = work_res.json()
        assert wbody["status"] == "COMPLETED"
        assert wbody["completed_steps_count"] == 2
        assert len(wbody["failover_events"]) == 1
        assert wbody["failover_events"][0]["from_container"] == "ctr-primary-limited"
        assert wbody["failover_events"][0]["to_container"] == "ctr-local-fallback"
        assert wbody["failover_events"][0]["preserved_completed_steps"] == 1

        # 4. Cost Graph endpoint reflects Step 1 spend ($0.008)
        graph = client.get("/vault/cost-graph", headers=headers)
        assert graph.status_code == 200
        gbody = graph.json()
        assert gbody["total_spent_usd"] == 0.008
        assert gbody["total_cap_usd"] == 0.01
        assert gbody["utilization_pct"] == 80.0
        assert len(gbody["by_provider"]) == 1
        assert len(gbody["series_by_day"]) == 1

        # 5. Encrypted Online Backup Export & Restore
        rate_limiter.reset()
        exp = client.post(
            "/backup/export-encrypted",
            headers=headers,
            json={"backup_passphrase": work_data["backup_passphrase"]},
        )
        assert exp.status_code == 200
        bundle = exp.json()
        assert bundle["containers_count"] == 2
        assert bundle["encrypted_keys_count"] == 1
        assert raw_secret not in exp.text

        # Wrong passphrase fails
        bad_rest = client.post(
            "/backup/restore-encrypted",
            headers=headers,
            json={
                "backup_passphrase": "WrongBackupPassphrase!999",
                "salt_hex": bundle["salt_hex"],
                "nonce_b64": bundle["nonce_b64"],
                "encrypted_bundle_b64": bundle["encrypted_bundle_b64"],
            },
        )
        assert bad_rest.status_code == 400

        # Delete local container, then restore from encrypted bundle
        with SessionLocal() as db:
            db.query(ModelContainer).filter(ModelContainer.id == "ctr-local-fallback").delete()
            db.commit()

        ok_rest = client.post(
            "/backup/restore-encrypted",
            headers=headers,
            json={
                "backup_passphrase": work_data["backup_passphrase"],
                "salt_hex": bundle["salt_hex"],
                "nonce_b64": bundle["nonce_b64"],
                "encrypted_bundle_b64": bundle["encrypted_bundle_b64"],
            },
        )
        assert ok_rest.status_code == 200
        assert ok_rest.json()["restored_containers"] == 1


def test_compared_path_expected_confirmation_and_drift_detection(client: TestClient):
    users = load_json("users.json")
    alice = users["valid_users"][0]
    clock = _SimulatedClock()

    with patch("app.auth.service.time.time", side_effect=clock.time):
        secret, _ = _register_and_enable_mfa(client, alice)
        access_token, _ = _login_full(client, alice, secret, clock)
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Device-Fingerprint": alice["device_fingerprint"],
        }

        assert client.post(
            "/containers",
            headers=headers,
            json={
                "container_id": "ctr-compare-local",
                "display_name": "Local Compare Worker",
                "provider": "ollama",
                "model_name": "llama3.2",
                "is_local": True,
                "privacy_level": "full_private",
            },
        ).status_code == 200

        # Step 1: Plan work with Expected Output Contract (no model runs yet)
        plan_res = client.post(
            "/orchestrator/works/plan",
            headers=headers,
            json={
                "title": "Compare Test Work",
                "goal_text": "Verify expected vs actual comparison.",
                "assigned_container_ids": ["ctr-compare-local"],
                "steps": [
                    {
                        "step_name": "Generate Summary",
                        "preferred_container_id": "ctr-compare-local",
                        "prompt": "Summarize local security.",
                    }
                ],
                "expected_output": {
                    "expected_output_summary": "A concise summary mentioning Local and Completed.",
                    "expected_format": "markdown",
                    "required_keywords": ["Local", "Completed"],
                    "min_length_chars": 20,
                },
            },
        )
        assert plan_res.status_code == 200
        plan_body = plan_res.json()
        assert plan_body["status"] == "AWAITING_EXPECTED_CONFIRMATION"
        work_id = plan_body["work_id"]

        # Step 2a: Cannot execute if expected_confirmed=False
        unconfirmed = client.post(
            f"/orchestrator/works/{work_id}/confirm-and-run",
            headers=headers,
            json={"expected_confirmed": False},
        )
        assert unconfirmed.status_code == 400

        # Step 2b: User confirms expected output -> models run -> MATCHED
        confirmed = client.post(
            f"/orchestrator/works/{work_id}/confirm-and-run",
            headers=headers,
            json={"expected_confirmed": True},
        )
        assert confirmed.status_code == 200
        cbody = confirmed.json()
        assert cbody["status"] == "COMPLETED"
        assert cbody["comparison_report"]["comparison_verdict"] == "MATCHED"
        assert cbody["comparison_report"]["match_score"] == 100
        assert cbody["comparison_report"]["missing_keywords"] == []

        # Step 3: Drift detection when expected keywords are NOT in actual output
        plan2 = client.post(
            "/orchestrator/works/plan",
            headers=headers,
            json={
                "title": "Drift Test Work",
                "goal_text": "Check drift detection.",
                "assigned_container_ids": ["ctr-compare-local"],
                "steps": [
                    {
                        "step_name": "Step 1",
                        "preferred_container_id": "ctr-compare-local",
                        "prompt": "Run task.",
                    }
                ],
                "expected_output": {
                    "expected_output_summary": "Must include quantum-flux-999.",
                    "expected_format": "markdown",
                    "required_keywords": ["quantum-flux-999", "hyper-matrix-888"],
                    "min_length_chars": 20,
                },
            },
        )
        work_id_2 = plan2.json()["work_id"]
        rate_limiter.reset()
        drift_res = client.post(
            f"/orchestrator/works/{work_id_2}/confirm-and-run",
            headers=headers,
            json={"expected_confirmed": True},
        )
        assert drift_res.status_code == 200
        dbody = drift_res.json()
        assert dbody["comparison_report"]["comparison_verdict"] == "DRIFT_DETECTED"
        assert len(dbody["comparison_report"]["missing_keywords"]) == 2
