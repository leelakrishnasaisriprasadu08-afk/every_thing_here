"""Cryptographic primitives: Argon2id, AES-256-GCM + AAD, SHA-256, JWT, and RAM zeroing."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jwt

from app.core.config import settings


_password_hasher = PasswordHasher(
    time_cost=settings.ARGON2_TIME_COST,
    memory_cost=settings.ARGON2_MEMORY_COST_KB,
    parallelism=settings.ARGON2_PARALLELISM,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def generate_salt_hex(length: int = 32) -> str:
    """Generate a cryptographically random hex salt."""
    return os.urandom(length).hex()


def derive_vault_key(password: str, salt_hex: str) -> bytearray:
    """Derive a 32-byte Master Vault Key (MVK) using Argon2id.

    Returns a mutable bytearray so callers can zero it from RAM after locking/use.
    """
    raw = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=bytes.fromhex(salt_hex),
        time_cost=settings.ARGON2_TIME_COST,
        memory_cost=settings.ARGON2_MEMORY_COST_KB,
        parallelism=settings.ARGON2_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )
    return bytearray(raw)


def zero_bytearray(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray with zeros to minimize secret lifetime in RAM."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def aes_gcm_encrypt(key: bytes | bytearray, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and Additional Authenticated Data (AAD).

    Returns (nonce, ciphertext_with_tag).
    """
    nonce = os.urandom(12)  # 96-bit unique nonce
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_gcm_decrypt(key: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM ciphertext and verify integrity + AAD."""
    aesgcm = AESGCM(bytes(key))
    return aesgcm.decrypt(nonce, ciphertext, aad)


def derive_system_key() -> bytes:
    """Derive a fixed 32-byte key from SYSTEM_AT_REST_KEY for TOTP secret encryption."""
    return hashlib.sha256(settings.SYSTEM_AT_REST_KEY.encode("utf-8")).digest()


def sha256_hex(value: str) -> str:
    """Return hex-encoded SHA-256 digest for token/fingerprint hashing."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Timing-safe string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a high-entropy URL-safe opaque token."""
    return secrets.token_urlsafe(nbytes)


def create_jwt(
    subject: str,
    token_type: str,
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a signed JWT with explicit type, subject, and expiry."""
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "iat": now,
        "exp": now + expires_delta,
        "jti": secrets.token_hex(12),
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_jwt(token: str, expected_type: str) -> dict[str, Any]:
    """Decode and validate a JWT, enforcing its expected token type."""
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"Expected token type '{expected_type}'")
    return payload


def text_to_hex(value: str) -> str:
    """Encode a UTF-8 string into lowercase hexadecimal representation."""
    return value.encode("utf-8").hex()


def hex_to_text(hex_value: str) -> str:
    """Decode a hexadecimal string back into UTF-8 text."""
    return bytes.fromhex(hex_value).decode("utf-8")


def encode_json_hex(data: dict[str, Any]) -> str:
    """Serialize a dictionary canonically and encode as lowercase hexadecimal."""
    import json
    return text_to_hex(json.dumps(data, sort_keys=True, separators=(",", ":")))


def decode_json_hex(hex_value: str) -> dict[str, Any]:
    """Decode a hex-encoded JSON payload back into a dictionary."""
    import json
    return json.loads(hex_to_text(hex_value))
