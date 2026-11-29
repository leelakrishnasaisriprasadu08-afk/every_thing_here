"""Phase 5 Model Adapters for Local (Ollama) and Cloud (OpenAI, Gemini, Anthropic, Mock)."""

from dataclasses import dataclass
import httpx


@dataclass(frozen=True)
class ModelCallResult:
    provider: str
    model_name: str
    output_text: str
    tokens_used: int


def execute_local_ollama_call(
    model_name: str,
    prompt: str,
    temperature: float = 0.3,
    max_tokens: int = 2000,
    timeout_seconds: int = 60,
    ollama_base_url: str = "http://127.0.0.1:11434",
    keep_alive: int | str | None = 0,
    transport: httpx.BaseTransport | None = None,
) -> ModelCallResult:
    """Execute inference against local Ollama instance (127.0.0.1 only).

    Defaults to keep_alive=0 so Ollama unloads the model after completion when switching models.
    """
    url = f"{ollama_base_url.rstrip('/')}/api/generate"
    payload = {
        "model": model_name,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": temperature, "num_predict": max_tokens},
    }
    if keep_alive is not None:
        payload["keep_alive"] = keep_alive
    with httpx.Client(timeout=timeout_seconds, transport=transport) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
    return ModelCallResult(
        provider="ollama",
        model_name=model_name,
        output_text=data.get("response", ""),
        tokens_used=int(data.get("eval_count", 0)) + int(data.get("prompt_eval_count", 0)),
    )


def execute_cloud_model_call(
    provider: str,
    model_name: str,
    raw_api_key: str,
    prompt: str,
    temperature: float = 0.7,
    max_tokens: int = 2000,
    timeout_seconds: int = 60,
    transport: httpx.BaseTransport | None = None,
) -> ModelCallResult:
    """Execute an authenticated cloud model call using a JIT-decrypted key.

    Security rule: API keys are ALWAYS sent in HTTP headers, never in URL query strings.
    """
    if provider == "mock":
        return ModelCallResult(
            provider="mock",
            model_name=model_name,
            output_text=f"[Mock {model_name}] Completed inference ({len(prompt)} chars).",
            tokens_used=max(1, len(prompt) // 4),
        )

    with httpx.Client(timeout=timeout_seconds, transport=transport) as client:
        if provider == "openai":
            resp = client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {raw_api_key}", "Content-Type": "application/json"},
                json={
                    "model": model_name,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"]
            tokens = int(data.get("usage", {}).get("total_tokens", 0))
            return ModelCallResult("openai", model_name, text, tokens)

        if provider == "gemini":
            # Key sent in x-goog-api-key header (never in URL query string)
            resp = client.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
                headers={"x-goog-api-key": raw_api_key, "Content-Type": "application/json"},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
                },
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            tokens = int(data.get("usageMetadata", {}).get("totalTokenCount", 0))
            return ModelCallResult("gemini", model_name, text, tokens)

        if provider == "anthropic":
            resp = client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": raw_api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model_name,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["content"][0]["text"]
            usage = data.get("usage", {})
            tokens = int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0))
            return ModelCallResult("anthropic", model_name, text, tokens)

    raise ValueError(f"Unsupported cloud provider: {provider}")
