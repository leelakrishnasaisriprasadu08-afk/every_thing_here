"""Multi-bucket rate limiter and automated scanner/flood defense."""

from collections import defaultdict, deque
from dataclasses import dataclass
import time
from fastapi import HTTPException, status


@dataclass(frozen=True)
class RateLimitRule:
    max_requests: int
    window_seconds: int


RATE_LIMIT_RULES: dict[str, RateLimitRule] = {
    "auth": RateLimitRule(max_requests=5, window_seconds=60),
    "auth_interactive": RateLimitRule(max_requests=25, window_seconds=60),
    "vault_write": RateLimitRule(max_requests=5, window_seconds=300),
    "ai_proxy": RateLimitRule(max_requests=3, window_seconds=60),
    "read": RateLimitRule(max_requests=60, window_seconds=60),
}


class MultiBucketRateLimiter:
    """In-memory sliding-window rate limiter with IP ban support."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._banned_ips: dict[str, float] = {}
        self._suspicious_counts: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        """Clear all rate-limit counters and bans (used in test setup)."""
        self._hits.clear()
        self._banned_ips.clear()
        self._suspicious_counts.clear()

    def ban_ip(self, ip: str, duration_seconds: int = 900) -> None:
        """Temporarily ban an IP address (e.g. honeypot trigger or scanner flood)."""
        self._banned_ips[ip] = time.monotonic() + duration_seconds

    def is_banned(self, ip: str) -> bool:
        expiry = self._banned_ips.get(ip)
        if expiry is None:
            return False
        if time.monotonic() >= expiry:
            del self._banned_ips[ip]
            return False
        return True

    def record_suspicious(self, ip: str, threshold: int = 15, window_seconds: int = 60) -> None:
        """Track rapid 401/403/404 probing; auto-ban if threshold exceeded."""
        now = time.monotonic()
        q = self._suspicious_counts[ip]
        while q and (now - q[0]) > window_seconds:
            q.popleft()
        q.append(now)
        if len(q) >= threshold:
            self.ban_ip(ip, duration_seconds=900)

    def check(self, bucket: str, key: str) -> None:
        """Enforce rate limit for (bucket, key). Raises HTTP 429 on overflow."""
        if self.is_banned(key):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many suspicious requests. Access temporarily blocked.",
                headers={"Retry-After": "900"},
            )

        rule = RATE_LIMIT_RULES.get(bucket, RATE_LIMIT_RULES["read"])
        now = time.monotonic()
        q = self._hits[(bucket, key)]
        while q and (now - q[0]) > rule.window_seconds:
            q.popleft()

        if len(q) >= rule.max_requests:
            retry_after = max(1, int(rule.window_seconds - (now - q[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for '{bucket}'. Slow down.",
                headers={"Retry-After": str(retry_after)},
            )
        q.append(now)


rate_limiter = MultiBucketRateLimiter()
