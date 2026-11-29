"""Phase 7 tests: Work Groups, Pub/Sub Contracts, Bus Poisoning Defense, and Parallel Runs."""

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
