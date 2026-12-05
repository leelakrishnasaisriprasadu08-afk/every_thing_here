"""Optional Supabase REST sync for non-sensitive login/registration identity metadata.

Data-First Rule: NEVER send passwords, TOTP secrets, or API keys to Supabase.
"""

from datetime import datetime, timezone
import httpx

from app.core.config import settings


def is_supabase_configured() -> bool:
    return bool(settings.SUPABASE_URL.strip() and settings.SUPABASE_KEY.strip())


def sync_login_event_to_supabase(
    user_id: str,
    email: str,
    event_type: str,
    device_name: str = "Local Workstation",
) -> str:
    """Sync sanitized login/registration metadata to Supabase `user_logins` table.

    Returns status string: 'synced' | 'skipped_offline' | 'error:<msg>'.
    """
    if not is_supabase_configured():
        return "skipped_offline"

    url = f"{settings.SUPABASE_URL.rstrip('/')}/rest/v1/user_logins"
    headers = {
        "apikey": settings.SUPABASE_KEY,
        "Authorization": f"Bearer {settings.SUPABASE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=minimal",
    }
    payload = {
        "user_id": user_id,
        "email_hex": email.encode("utf-8").hex(),
        "event_type_hex": event_type.encode("utf-8").hex(),
        "device_name_hex": device_name.encode("utf-8").hex(),
        "synced_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
        return "synced"
    except Exception as exc:
        return f"error:{exc}"
