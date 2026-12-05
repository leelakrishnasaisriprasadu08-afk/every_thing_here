"""Core configuration and security baseline for HybridMind."""

from pathlib import Path
import secrets
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    """Application settings with secure local-first defaults."""

    model_config = SettingsConfigDict(env_prefix="HYBRIDMIND_", extra="ignore")

    APP_NAME: str = "HybridMind Backend"
    HOST: str = "127.0.0.1"  # Local-first: never bind 0.0.0.0 by default
    PORT: int = 8000

    # Local-first SQLite database path
    DATABASE_URL: str = f"sqlite:///{(DATA_DIR / 'hybridmind.db').as_posix()}"

    # JWT signing secret (ephemeral per-boot fallback for local dev; override via env in prod)
    JWT_SECRET_KEY: str = secrets.token_urlsafe(48)
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    PRE_AUTH_TOKEN_EXPIRE_MINUTES: int = 3
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Local system key used to encrypt TOTP secrets at rest in SQLite
    SYSTEM_AT_REST_KEY: str = secrets.token_urlsafe(32)

    # Argon2id parameters (memory-hard password & MVK derivation)
    ARGON2_TIME_COST: int = 3
    ARGON2_MEMORY_COST_KB: int = 65536  # 64 MB
    ARGON2_PARALLELISM: int = 4

    # Security & Flood Protection
    MAX_PAYLOAD_BYTES: int = 1_048_576  # 1 MB
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15
    VAULT_IDLE_TIMEOUT_MINUTES: int = 15

    # Testing / Dev flags
    EXPOSE_LOCAL_VERIFICATION_CODES: bool = True  # Local-first CLI/test visibility

    # Optional Supabase Cloud Sync (for login/identity metadata only — never Class 0 secrets)
    SUPABASE_URL: str = ""
    SUPABASE_KEY: str = ""

    # Optional real-time OAuth & SMS gateway integrations (fall back cleanly to local real-time flows when unset)
    GOOGLE_CLIENT_ID: str = ""
    GITHUB_CLIENT_ID: str = ""
    SMS_WEBHOOK_URL: str = ""


settings = Settings()
