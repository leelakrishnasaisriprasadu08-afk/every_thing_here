"""Phase 5 tests: Local Ollama & Cloud Model Adapters, Catalog, Health, and Header Security."""

import json
from fastapi.testclient import TestClient
import httpx

from app.models_hub.adapters import execute_cloud_model_call, execute_local_ollama_call
from tests.test_phase1_phase2 import (
    clean_state,  # noqa: F401
    client,  # noqa: F401
    load_json,
)
from tests.test_phase3_containers import _setup_authenticated_user_with_vault


def test_model_catalog_and_ollama_health(client: TestClient):
    headers, _ = _setup_authenticated_user_with_vault(client)

    cat = client.get("/models/catalog", headers=headers)
    assert cat.status_code == 200
    providers = {m["provider"] for m in cat.json()["models"]}
    assert {"ollama", "openai", "gemini", "anthropic"}.issubset(providers)

    health = client.get("/models/ollama/health", headers=headers)
    assert health.status_code == 200
    assert health.json()["status"] in ("online", "offline")


def test_cloud_and_ollama_adapters_with_mock_transport():
    samples = load_json("models_hub_samples.json")

    # 1. Local Ollama adapter
    def ollama_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://127.0.0.1:11434/api/generate"
        return httpx.Response(200, json={"response": samples["ollama_sample"]["mock_response"], "eval_count": 20, "prompt_eval_count": 10})

    res_ol = execute_local_ollama_call(
        model_name=samples["ollama_sample"]["model_name"],
        prompt=samples["ollama_sample"]["prompt"],
        transport=httpx.MockTransport(ollama_handler),
    )
    assert res_ol.provider == "ollama"
    assert res_ol.tokens_used == 30
    assert "reverse_str" in res_ol.output_text

    # 2. OpenAI adapter (Bearer header)
    def openai_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer sk-test-openai-key"
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": samples["openai_sample"]["mock_response"]}}],
                "usage": {"total_tokens": 42},
            },
        )

    res_oai = execute_cloud_model_call(
        provider="openai",
        model_name=samples["openai_sample"]["model_name"],
        raw_api_key="sk-test-openai-key",
        prompt=samples["openai_sample"]["prompt"],
        transport=httpx.MockTransport(openai_handler),
    )
    assert res_oai.tokens_used == 42
    assert "HybridMind" in res_oai.output_text

    # 3. Gemini adapter (x-goog-api-key header, NEVER in URL!)
    def gemini_handler(request: httpx.Request) -> httpx.Response:
        assert "key=" not in str(request.url)
        assert request.headers["x-goog-api-key"] == "AIzaTestHeaderOnlyKey"
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": samples["gemini_sample"]["mock_response"]}]}}],
                "usageMetadata": {"totalTokenCount": 25},
            },
        )

    res_gem = execute_cloud_model_call(
        provider="gemini",
        model_name=samples["gemini_sample"]["model_name"],
        raw_api_key="AIzaTestHeaderOnlyKey",
        prompt=samples["gemini_sample"]["prompt"],
        transport=httpx.MockTransport(gemini_handler),
    )
    assert res_gem.tokens_used == 25
    assert "privacy" in res_gem.output_text

    # 4. Anthropic adapter (x-api-key header)
    def anthropic_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == "sk-ant-test-key"
        return httpx.Response(
            200,
            json={
                "content": [{"text": samples["anthropic_sample"]["mock_response"]}],
                "usage": {"input_tokens": 10, "output_tokens": 15},
            },
        )

    res_ant = execute_cloud_model_call(
        provider="anthropic",
        model_name=samples["anthropic_sample"]["model_name"],
        raw_api_key="sk-ant-test-key",
        prompt=samples["anthropic_sample"]["prompt"],
        transport=httpx.MockTransport(anthropic_handler),
    )
    assert res_ant.tokens_used == 25
    assert "defense-in-depth" in res_ant.output_text


def test_public_ollama_chat_with_redaction_and_verifier_metrics(client: TestClient):
    r = client.post(
        "/models/public-chat",
        json={
            "prompt": "Explain HybridMind security without leaking sk-proj-SECRET1234567890ABCD",
            "model_name": "llama3.2",
            "deep_think": True,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["model_name"] == "llama3.2"
    assert body["deep_think"] is True
    assert body["redactions_count"] == 1
    assert body["latency_ms"] >= 1
    assert body["tokens_used"] >= 1
    assert body["verifier_verdict"] == "PASS"
    assert body["verifier_score"] == 100
    assert "sk-proj-SECRET" not in body["reply"]
