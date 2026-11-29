"""Phase 5 Model Catalog & Local Ollama Health Router."""

from fastapi import APIRouter, Depends
import httpx

from app.auth.service import get_current_user_and_session
from app.core.rate_limit import rate_limiter
from app.db.models import User, UserSession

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
