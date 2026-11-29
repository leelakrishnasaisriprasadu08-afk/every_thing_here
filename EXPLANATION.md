# 📖 HybridMind — Complete Code & Syntax Explanation (`EXPLANATION.md`)

> This guide explains **every major piece of code** we wrote across **Phase 0, Phase 1, Phase 2, and Phase 3**, breaking down **how the syntax works** and **why we chose each approach** instead of common alternatives.

---

## 1. Phase 0 — Config, Security Perimeter & Local-First Database

### A. Local-First Network Binding & Settings (`backend/app/core/config.py`)

```python
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HYBRIDMIND_", extra="ignore")
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    MAX_PAYLOAD_BYTES: int = 1_048_576  # 1 MB
```

- **Syntax Explanation:**
  - `BaseSettings` (from `pydantic-settings`) automatically loads values from environment variables (prefixed with `HYBRIDMIND_`, e.g., `HYBRIDMIND_HOST`) and validates their types at startup.
  - `1_048_576` uses Python's numeric underscore separator for readability (`1 MB = 1024 * 1024` bytes).
- **Why we chose this:**
  - **Default `127.0.0.1` instead of `0.0.0.0`:** Binding to `127.0.0.1` ensures only your local machine can reach the API by default — external LAN/internet scanners cannot hit the port.
  - **Pydantic `BaseSettings` instead of raw `os.getenv()`:** If a setting has the wrong type (e.g., a string where an integer is expected), the app fails fast at boot instead of crashing mid-request.

---

### B. SQLite Pragmas (`backend/app/db/database.py`)

```python
@event.listens_for(eng, "connect")
def _set_sqlite_pragmas(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.close()
```

- **Syntax Explanation:**
  - `@event.listens_for(eng, "connect")` is a SQLAlchemy decorator that runs a callback every time a new raw SQLite connection opens.
  - `PRAGMA foreign_keys=ON;` turns on foreign-key cascade enforcement (disabled by default in SQLite!).
  - `PRAGMA journal_mode=WAL;` switches SQLite to Write-Ahead Logging.
- **Why we chose this:**
  - Without `foreign_keys=ON`, deleting a `User` wouldn't cascade-delete their `APIKey`s or `UserSession`s.
  - `WAL` mode lets multiple async FastAPI readers read simultaneously without blocking writes.

---

### C. Security Perimeter Middleware & Honeypots (`backend/app/main.py`)

```python
@app.middleware("http")
async def security_perimeter_middleware(request: Request, call_next):
    ip = request.client.host if request.client else "127.0.0.1"
    if rate_limiter.is_banned(ip):
        return JSONResponse(status_code=429, content={"detail": "..."})
    ...
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response
```

- **Syntax Explanation:**
  - `@app.middleware("http")` wraps every single HTTP request before it reaches any route handler, and inspects/modifies the `Response` on the way out.
  - `await call_next(request)` hands control to the actual FastAPI endpoint asynchronously.
- **Why we chose this:**
  - Checking `is_banned(ip)` and `MAX_PAYLOAD_BYTES` in middleware drops abusive traffic **before** FastAPI parses JSON or hits the database.
  - `Cache-Control: no-store` prevents browsers or proxies from caching sensitive responses.
  - Honeypot routes (`/.env`, `/admin-backup.sql`) ban automated scanners on first touch because legitimate users never request those paths.

---

### D. Multi-Bucket Sliding-Window Rate Limiter (`backend/app/core/rate_limit.py`)

```python
class MultiBucketRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
```

- **Syntax Explanation:**
  - `defaultdict(deque)` creates an empty double-ended queue (`collections.deque`) automatically for any new `(bucket, key)` tuple.
  - `q.popleft()` removes timestamps older than `window_seconds` in $O(1)$ time.
- **Why we chose this:**
  - **Separate buckets (`auth`, `vault_write`, `ai_proxy`, `read`) instead of one global limit:** A user polling `/containers` (`60/min`) shouldn't be blocked, while `/vault/proxy/infer` (`3/min`) and `/auth/login/step1` (`5/min`) stay tightly locked down against brute-force and API cost-drain attacks.
  - **Sliding window (`deque`) instead of fixed-minute buckets:** Prevents burst-at-the-boundary attacks (e.g., 5 requests at `00:59` + 5 at `01:01`).

---

## 2. Phase 1 — Cryptography & Multi-Step Authentication

### A. Argon2id Password & Key Derivation (`backend/app/core/security.py`)

```python
def derive_vault_key(password: str, salt_hex: str) -> bytearray:
    raw = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=bytes.fromhex(salt_hex),
        time_cost=settings.ARGON2_TIME_COST,
        memory_cost=settings.ARGON2_MEMORY_COST_KB,  # 64 MB
        parallelism=settings.ARGON2_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )
    return bytearray(raw)
```

- **Syntax Explanation:**
  - `bytes.fromhex(salt_hex)` converts the 64-character hex string stored in SQLite back into 32 raw bytes.
  - `bytearray(raw)` wraps the 32-byte key in a **mutable** byte buffer (unlike `bytes`, which is immutable in Python).
- **Why we chose this:**
  - **Argon2id instead of bcrypt or SHA-256:** Argon2id is memory-hard (`64 MB` per hash), making GPU/ASIC brute-force cracking orders of magnitude more expensive.
  - **`bytearray` instead of `bytes`:** Because Python `bytes` cannot be modified in place, `bytearray` lets `zero_bytearray()` overwrite every byte with `0x00` in RAM when the Vault locks or a proxy call finishes.

---

### B. Multi-Step Auth, TOTP Replay Guard & Refresh Rotation (`backend/app/auth/service.py`)

```python
def _verify_totp_with_replay_guard(db: Session, mfa: MFACredential, totp_code: str) -> bool:
    ...
    current_step = int(time.time() // 30)
    for offset in (-1, 0, 1):
        step = current_step + offset
        if totp.at(step * 30) == totp_code:
            if mfa.last_used_totp_step is not None and step <= mfa.last_used_totp_step:
                return False  # Replay blocked!
            mfa.last_used_totp_step = step
            db.commit()
            return True
    return False
```

- **Syntax Explanation:**
  - `int(time.time() // 30)` calculates the current 30-second TOTP time-step index using floor division (`//`).
  - Checking `offset in (-1, 0, 1)` allows `±30s` clock drift while `step <= mfa.last_used_totp_step` rejects any code from the same or earlier window.
- **Why we chose this:**
  - Standard TOTP libraries allow the *same* 6-digit code to be submitted multiple times within 30 seconds. Storing `last_used_totp_step` makes every 6-digit code **strictly single-use**.
  - **Refresh Token Family Revocation:** In `rotate_refresh_token()`, every refresh token is single-use (`is_used = True`). If an attacker replays an already-used refresh token, **all sessions sharing that `family_id` are revoked immediately**.
  - **IP & Device Pinning (`get_current_user_and_session`):** Every request checks `ip_hash` and `X-Device-Fingerprint`. If a stolen JWT is replayed from another device/IP, both the session and the RAM Vault key are wiped instantly.

---

## 3. Phase 2 — Encrypted API Key Vault & Breach Containment

### A. AES-256-GCM with Additional Authenticated Data (`backend/app/vault/service.py`)

```python
def _build_aad(user_id: str, key_id: str, provider: str) -> bytes:
    return f"{user_id}:{key_id}:{provider}".encode("utf-8")

nonce, ciphertext = aes_gcm_encrypt(mvk, bytes(raw_buf), aad=aad)
```

- **Syntax Explanation:**
  - `aes_gcm_encrypt` uses `AESGCM` from `cryptography` with a fresh 96-bit random `nonce` (`os.urandom(12)`), producing authenticated ciphertext + 16-byte GCM tag.
  - `aad` (Additional Authenticated Data) is not encrypted, but is mathematically bound to the authentication tag.
- **Why we chose this:**
  - **AES-256-GCM instead of AES-CBC:** GCM provides both confidentiality *and* integrity/tamper detection in one primitive.
  - **Why AAD matters:** If an attacker tampers with the SQLite file to swap an encrypted key blob from User A to User B (or change `provider` from `openai` to `mock`), `aes_gcm_decrypt` raises `InvalidTag` and refuses to decrypt.

---

### B. RAM-Only Master Vault Key & Write-Only JIT Proxy

```python
try:
    plaintext_bytes = aes_gcm_decrypt(mvk, record.nonce, record.encrypted_key_blob, aad=aad)
    decrypted_buf = bytearray(plaintext_bytes)
    ...
finally:
    zero_bytearray(decrypted_buf)
```

- **Syntax Explanation:**
  - `try ... finally:` guarantees `zero_bytearray(decrypted_buf)` runs **even if an exception occurs** during the outbound model call.
- **Why we chose this:**
  - **Cryptographic Separation:** The Phase 1 JWT never contains the `MVK`. Only the user's raw password can unlock the Vault into `VaultRAMStore` (which auto-locks after 15 minutes idle).
  - **Write-Only Vault + JIT Proxy:** There is no endpoint that returns a raw key. Even if a model container is prompt-injected, it cannot leak the key because **the key never enters the container**.

---

## 4. Phase 3 — Boxed Model Containers & User Control Plane

### A. Pre-Flight PII & Secret Redactor (`backend/app/containers/redactor.py`)

```python
_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    ...
]

def sanitize_instruction(text: str) -> tuple[str, int]:
    sanitized = text
    total_redactions = 0
    for pattern, replacement in _REDACTION_PATTERNS:
        sanitized, count = pattern.subn(replacement, sanitized)
        total_redactions += count
    return sanitized, total_redactions
```

- **Syntax Explanation:**
  - `re.compile(...)` pre-compiles regex patterns once at module import time for speed.
  - `pattern.subn(replacement, sanitized)` performs substitution and returns `(new_string, number_of_replacements)` in a single pass.
- **Why we chose this:**
  - Redacting **before** the Study Card is shown lets the user verify that secrets (`sk-proj-...`, emails, private keys) were caught *before* approving cloud execution.

---

### B. Dynamic Container Mode Selection (`backend/app/containers/templates.py`)

```python
def select_container_mode(
    data_quantity_chars: int,
    data_quality: str,
    data_value: str,
    privacy_level: str,
) -> tuple[str, str]:
    if data_value == "critical" or data_quality == "low" or data_quantity_chars > 8000:
        return ("strict_manual", "...")
```

- **Syntax Explanation:**
  - Pure deterministic function returning a `(mode, rationale)` tuple based on four inputs.
- **Why we chose this:**
  - **Deterministic rules instead of an LLM router for safety:** Safety modes (`strict_manual`, `staged_review`, `batch_group`, `auto_monitored`) must be predictable and auditable — high-value/low-quality/large data *always* forces `strict_manual` study & approval.

---

### C. Tool Firewall & Study-Approval Gate (`backend/app/containers/service.py`)

```python
for tool in req.requested_tools:
    if tool in denied_tools or tool not in allowed_tools:
        raise HTTPException(status_code=403, detail=...)
```

- **Syntax Explanation:**
  - Uses Python `set` membership (`in` / `not in`) in $O(1)$ average time to enforce a strict **default-deny** allowlist (`allowed_tools`) + explicit denylist (`denied_tools`).
- **Why we chose this:**
  - **Default-Deny Firewall:** Even if a tool isn't listed in `denied_tools`, if it's not explicitly in `allowed_tools`, it is blocked (`403`) and logged.
  - **Mandatory `studied_confirmed=True`:** The User Control Plane requires the user to study the requirements card (`GET /containers/instructions/{id}/study`), optionally edit the instruction, and explicitly mark `studied_confirmed=True` before the container can transition from `PENDING_APPROVAL` → `RUNNING`.
