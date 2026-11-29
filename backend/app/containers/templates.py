"""Pre-built starter container templates & dynamic Container Mode selector."""

from typing import Any


STARTER_TEMPLATES: dict[str, dict[str, Any]] = {
    "private_code_assistant": {
        "template_name": "private_code_assistant",
        "display_name": "Private Code Assistant",
        "provider": "ollama",
        "model_name": "deepseek-coder-local",
        "is_local": True,
        "temperature": 0.2,
        "max_tokens": 4000,
        "timeout_seconds": 90,
        "allowed_tools": ["filesystem_read", "linter"],
        "denied_tools": ["web_search", "shell_exec", "database"],
        "privacy_level": "full_private",
        "redaction_enabled": True,
        "max_cost_usd_per_run": 0.0,
        "default_mode": "strict_manual",
    },
    "creative_cloud_writer": {
        "template_name": "creative_cloud_writer",
        "display_name": "Creative Cloud Writer",
        "provider": "openai",
        "model_name": "gpt-4o",
        "is_local": False,
        "temperature": 0.85,
        "max_tokens": 2000,
        "timeout_seconds": 60,
        "allowed_tools": ["web_search"],
        "denied_tools": ["filesystem_read", "filesystem_write", "shell_exec", "database"],
        "privacy_level": "public_only",
        "redaction_enabled": True,
        "max_cost_usd_per_run": 0.05,
        "default_mode": "staged_review",
    },
    "research_analyst": {
        "template_name": "research_analyst",
        "display_name": "Research Analyst",
        "provider": "gemini",
        "model_name": "gemini-2.0-flash",
        "is_local": False,
        "temperature": 0.1,
        "max_tokens": 8000,
        "timeout_seconds": 60,
        "allowed_tools": ["web_search", "calculator"],
        "denied_tools": ["filesystem_write", "shell_exec"],
        "privacy_level": "public_only",
        "redaction_enabled": True,
        "max_cost_usd_per_run": 0.03,
        "default_mode": "strict_manual",
    },
    "local_image_generator": {
        "template_name": "local_image_generator",
        "display_name": "Local Image Generator",
        "provider": "ollama",
        "model_name": "stable-diffusion-local",
        "is_local": True,
        "temperature": 0.7,
        "max_tokens": 1024,
        "timeout_seconds": 120,
        "allowed_tools": ["local_gpu"],
        "denied_tools": ["web_search", "shell_exec", "filesystem_read"],
        "privacy_level": "full_private",
        "redaction_enabled": True,
        "max_cost_usd_per_run": 0.0,
        "default_mode": "batch_group",
    },
}


def select_container_mode(
    data_quantity_chars: int,
    data_quality: str,
    data_value: str,
    privacy_level: str,
) -> tuple[str, str]:
    """Select the safest Container Mode based on data quantity, quality, and value.

    Returns (mode, rationale).
    """
    if data_value == "critical" or data_quality == "low" or data_quantity_chars > 8000:
        return (
            "strict_manual",
            "High-sensitivity, low-quality, or large-volume data requires strict line-by-line user study and approval.",
        )
    if data_value == "high" or data_quantity_chars > 1500:
        return (
            "staged_review",
            "High-value or medium-volume data requires staged review of requirements and redacted payload.",
        )
    if data_value == "low" and data_quality == "high" and data_quantity_chars <= 500 and privacy_level == "public_only":
        return (
            "auto_monitored",
            "Small, high-quality, low-value public payload eligible for monitored execution.",
        )
    return (
        "batch_group",
        "Clean medium-value payload eligible for group-level approval.",
    )
