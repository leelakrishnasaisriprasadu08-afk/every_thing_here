"""Phase 5 Model Catalog, Local Ollama Health & Public Home Chat Router."""

import time
from fastapi import APIRouter, Depends, Request
import httpx
from pydantic import BaseModel, Field

from app.auth.service import get_current_user_and_session
from app.containers.redactor import sanitize_instruction
from app.core.rate_limit import rate_limiter
from app.db.models import User, UserSession
from app.models_hub.adapters import execute_local_ollama_call
from app.verifier.scanner import run_verifier

router = APIRouter(prefix="/models", tags=["Phase 5: Models Hub"])

MODEL_CATALOG = [
    {
        "provider": "ollama",
        "model_name": "deepseek-coder-local",
        "is_local": True,
        "strengths": ["code", "privacy", "offline"],
        "cost_per_1k_tokens_usd": 0.0,
    },
    {
        "provider": "ollama",
        "model_name": "llama3.2",
        "is_local": True,
        "strengths": ["reasoning", "summarization", "privacy", "offline"],
        "cost_per_1k_tokens_usd": 0.0,
    },
    {
        "provider": "openai",
        "model_name": "gpt-4o",
        "is_local": False,
        "strengths": ["creative", "general", "writing"],
        "cost_per_1k_tokens_usd": 0.005,
    },
    {
        "provider": "gemini",
        "model_name": "gemini-2.0-flash",
        "is_local": False,
        "strengths": ["research", "long_context", "fast"],
        "cost_per_1k_tokens_usd": 0.0005,
    },
    {
        "provider": "anthropic",
        "model_name": "claude-3-5-sonnet-20241022",
        "is_local": False,
        "strengths": ["code", "long_context", "analysis"],
        "cost_per_1k_tokens_usd": 0.003,
    },
]


@router.get("/catalog")
def get_model_catalog(auth: tuple[User, UserSession] = Depends(get_current_user_and_session)):
    user, _ = auth
    rate_limiter.check("read", user.id)
    return {"models": MODEL_CATALOG}


@router.get("/ollama/health")
def check_ollama_health(auth: tuple[User, UserSession] = Depends(get_current_user_and_session)):
    user, _ = auth
    rate_limiter.check("read", user.id)
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get("http://127.0.0.1:11434/api/tags")
            resp.raise_for_status()
            models = [m.get("name") for m in resp.json().get("models", [])]
            return {"status": "online", "local_models": models}
    except Exception:
        return {"status": "offline", "local_models": []}


class PublicChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=4000)
    model_name: str = Field(default="llama3.2", min_length=2, max_length=80)
    deep_think: bool = False


@router.post("/public-chat")
def public_ollama_chat(payload: PublicChatRequest, request: Request):
    """Home-page local Ollama demo chat with pre-flight redaction, latency metrics, and Verifier."""
    ip = request.client.host if request.client else "127.0.0.1"
    rate_limiter.check("ai_proxy", ip)

    sanitized_prompt, redactions = sanitize_instruction(payload.prompt)
    final_prompt = (
        f"Structure your answer clearly across key dimensions (goal, risks, next steps):\n{sanitized_prompt}"
        if payload.deep_think
        else sanitized_prompt
    )

    t0 = time.perf_counter()
    mode = "ollama-live"
    tokens_used = 0
    try:
        res = execute_local_ollama_call(
            model_name=payload.model_name,
            prompt=final_prompt,
            temperature=0.4 if payload.deep_think else 0.7,
            max_tokens=512,
            timeout_seconds=15,
            keep_alive="5m",
        )
        reply_text = res.output_text.strip() or "(Empty response from Ollama)"
        tokens_used = res.tokens_used
    except Exception:
        mode = "offline-fallback"
        reply_text = (
            f"Local Ollama ({payload.model_name}) is currently offline on 127.0.0.1:11434. "
            f"HybridMind still sanitized your prompt ({redactions} redactions) and verified this response. "
            f"Start Ollama (`ollama run {payload.model_name}`) to stream live local inference."
        )
        tokens_used = max(1, len(reply_text) // 4)

    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
    v_res = run_verifier(text=reply_text)
    if v_res["verdict"] == "BLOCK":
        reply_text = "[Blocked by HybridMind Phase 4 Verifier due to unsafe output pattern.]"

    return {
        "reply": reply_text,
        "model_name": payload.model_name,
        "mode": mode,
        "deep_think": payload.deep_think,
        "latency_ms": latency_ms,
        "tokens_used": tokens_used,
        "redactions_count": redactions,
        "verifier_verdict": v_res["verdict"],
        "verifier_score": v_res["score"],
    }
