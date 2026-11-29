"""Phase 7 tests: Work Groups, Pub/Sub Contracts, Bus Poisoning Defense, and Parallel Runs."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.rate_limit import rate_limiter
from tests.test_phase1_phase2 import (
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)
from tests.test_phase3_containers import _setup_authenticated_user_with_vault


def test_workgroups_pubsub_poison_defense_and_parallel_run(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)
    wg_samples = load_json("workgroups_samples.json")

    # Create a local container shared/used by our test groups
    assert client.post(
        "/containers",
        headers=headers,
        json={
            "container_id": "ctr-wg-local",
            "display_name": "Local Group Worker",
            "provider": "ollama",
            "model_name": "llama3.2",
            "is_local": True,
            "privacy_level": "full_private",
        },
    ).status_code == 200

    # Create Writing, Code, and QA groups with strict Pub/Sub contracts
    assert client.post(
        "/workgroups",
        headers=headers,
        json={
            "group_id": "grp-writing",
            "name": "Writing Group",
            "group_type": "writing",
            "container_id": "ctr-wg-local",
            "publishes": ["hero_copy"],
            "subscribes": [],
        },
    ).status_code == 200

    assert client.post(
        "/workgroups",
        headers=headers,
        json={
            "group_id": "grp-code",
            "name": "Code Group",
            "group_type": "code",
            "container_id": "ctr-wg-local",
            "publishes": ["page_jsx"],
            "subscribes": [],
        },
    ).status_code == 200

    assert client.post(
        "/workgroups",
        headers=headers,
        json={
            "group_id": "grp-qa",
            "name": "QA Group",
            "group_type": "qa",
            "container_id": "ctr-wg-local",
            "publishes": ["qa_verdict"],
            "subscribes": ["hero_copy", "page_jsx"],
        },
    ).status_code == 200

    # 1. Pub/Sub enforcement: grp-writing cannot publish to page_jsx (403)
    bad_pub = client.post(
        "/workgroups/bus/publish",
        headers=headers,
        json={
            "run_id": wg_samples["run_id"],
            "sender_group_id": "grp-writing",
            "topic": "page_jsx",
            "payload": "Unauthorized topic write",
        },
    )
    assert bad_pub.status_code == 403

    # 2. Bus poisoning defense: malicious payload blocked by Phase 4 Verifier (403)
    poison = client.post(
        "/workgroups/bus/publish",
        headers=headers,
        json={
            "run_id": wg_samples["run_id"],
            "sender_group_id": "grp-writing",
            "topic": "hero_copy",
            "payload": wg_samples["poison_bus_payload"],
        },
    )
    assert poison.status_code == 403

    # 3. Subscribe enforcement: grp-code cannot read hero_copy (403)
    bad_read = client.get(
        f"/workgroups/bus/{wg_samples['run_id']}/read",
        headers=headers,
        params={"reader_group_id": "grp-code", "topic": "hero_copy"},
    )
    assert bad_read.status_code == 403

    # 4. Parallel execution: grp-writing & grp-code run concurrently, then grp-qa reads both
    rate_limiter.reset()
    run_res = client.post(
        "/workgroups/runs",
        headers=headers,
        json={
            "run_id": wg_samples["run_id"],
            "tasks": [
                {
                    "group_id": "grp-writing",
                    "prompt": wg_samples["writing_prompt"],
                    "publish_topic": "hero_copy",
                },
                {
                    "group_id": "grp-code",
                    "prompt": wg_samples["code_prompt"],
                    "publish_topic": "page_jsx",
                },
                {
                    "group_id": "grp-qa",
                    "prompt": wg_samples["qa_prompt"],
                    "publish_topic": "qa_verdict",
                },
            ],
        },
    )
    assert run_res.status_code == 200
    body = run_res.json()
    assert body["bus_messages_published"] == 3
    assert set(body["completed_groups"]) == {"grp-writing", "grp-code", "grp-qa"}

    # QA group can read hero_copy from the bus
    qa_read = client.get(
        f"/workgroups/bus/{wg_samples['run_id']}/read",
        headers=headers,
        params={"reader_group_id": "grp-qa", "topic": "hero_copy"},
    )
    assert qa_read.status_code == 200
    assert len(qa_read.json()) == 1
    assert body["ram_scheduler"]["max_local_slots"] >= 1


def test_ram_guard_low_ram_overflow_respects_privacy(client: TestClient):
    headers, mock_key_id = _setup_authenticated_user_with_vault(client)

    # Create: (1) public_only local container, (2) full_private local container, (3) cloud mock container
    assert client.post(
        "/containers",
        headers=headers,
        json={
            "container_id": "ctr-local-public",
            "display_name": "Public Local",
            "provider": "ollama",
            "model_name": "llama3.2",
            "is_local": True,
            "privacy_level": "public_only",
        },
    ).status_code == 200

    assert client.post(
        "/containers",
        headers=headers,
        json={
            "container_id": "ctr-local-private",
            "display_name": "Private Local",
            "provider": "ollama",
            "model_name": "llama3.2",
            "is_local": True,
            "privacy_level": "full_private",
        },
    ).status_code == 200

    assert client.post(
        "/containers",
        headers=headers,
        json={
            "container_id": "ctr-mock-writer-01",
            "display_name": "Cloud Overflow",
            "provider": "mock",
            "model_name": "mock-gpt4o",
            "is_local": False,
            "api_key_id": mock_key_id,
            "privacy_level": "public_only",
        },
    ).status_code == 200

    assert client.post(
        "/workgroups",
        headers=headers,
        json={
            "group_id": "grp-pub-local",
            "name": "Public Local Group",
            "group_type": "writing",
            "container_id": "ctr-local-public",
        },
    ).status_code == 200

    assert client.post(
        "/workgroups",
        headers=headers,
        json={
            "group_id": "grp-priv-local",
            "name": "Private Local Group",
            "group_type": "code",
            "container_id": "ctr-local-private",
        },
    ).status_code == 200

    # Simulate low free RAM (1024 MB < 4096 MB)
    rate_limiter.reset()
    with patch("app.workgroups.service.get_available_ram_mb", return_value=1024):
        res = client.post(
            "/workgroups/runs",
            headers=headers,
            json={
                "run_id": "run-low-ram-01",
                "tasks": [
                    {
                        "group_id": "grp-pub-local",
                        "prompt": "Write public tagline",
                        "min_local_ram_mb": 4096,
                        "overflow_cloud_container_id": "ctr-mock-writer-01",
                    },
                    {
                        "group_id": "grp-priv-local",
                        "prompt": "Review private code",
                        "min_local_ram_mb": 4096,
                        "overflow_cloud_container_id": "ctr-mock-writer-01",
                    },
                ],
            },
        )
    assert res.status_code == 200
    data = res.json()
    # Public group overflowed to cloud; Private group stayed local!
    assert len(data["ram_scheduler"]["overflow_events"]) == 1
    assert "grp-pub-local" in data["ram_scheduler"]["overflow_events"][0]
    assert "[Mock ctr-mock-writer-01]" in data["group_outputs"]["grp-pub-local"]
    assert "[Local Failover ctr-local-private]" in data["group_outputs"]["grp-priv-local"]
