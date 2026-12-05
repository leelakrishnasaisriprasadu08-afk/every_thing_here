"""HybridMind FastAPI Application Entry Point (Phase 0 + Phase 1 + Phase 2)."""

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse

from app.auth.router import router as auth_router
from app.backup.router import router as backup_router
from app.containers.router import router as containers_router
from app.core.config import settings
from app.core.rate_limit import rate_limiter
from app.db.database import init_db
from app.merger.router import router as merger_router
from app.models_hub.router import router as models_router
from app.orchestrator.router import router as orchestrator_router
from app.vault.router import router as vault_router
from app.verifier.router import router as verifier_router
from app.workgroups.router import router as workgroups_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version="0.2.0",
    docs_url="/docs",
    redoc_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def security_perimeter_middleware(request: Request, call_next):
    """Enforce payload size limit, IP ban check, and security response headers."""
    ip = request.client.host if request.client else "127.0.0.1"
    if rate_limiter.is_banned(ip):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Access temporarily blocked due to suspicious activity."},
        )

    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > settings.MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": "Payload exceeds maximum allowed size (1 MB)."},
        )

    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return response


@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "mode": "local-first", "host": settings.HOST}


@app.get("/system/security-audit", tags=["Phase 10: Hardening & Audit"])
def system_security_audit(request: Request):
    """Return non-sensitive security posture & hardening status."""
    from app.auth.service import get_current_user_and_session
    from app.db.database import SessionLocal
    from app.db.models import AuditLog, VerifierReport
    from app.vault.service import vault_ram_store

    auth_header = request.headers.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        return JSONResponse(status_code=401, content={"detail": "Authentication required for security audit."})

    with SessionLocal() as db:
        # Validate token via dependency helper
        from fastapi.security import HTTPAuthorizationCredentials
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=auth_header.split(" ", 1)[1])
        user, _ = get_current_user_and_session(
            request=request,
            credentials=creds,
            x_device_fingerprint=request.headers.get("x-device-fingerprint"),
            db=db,
        )
        audit_count = db.query(AuditLog).filter(AuditLog.user_id == user.id).count()
        blocked_count = db.query(VerifierReport).filter(VerifierReport.user_id == user.id, VerifierReport.verdict == "BLOCK").count()
        return {
            "host_binding": settings.HOST,
            "local_only": settings.HOST == "127.0.0.1",
            "max_payload_bytes": settings.MAX_PAYLOAD_BYTES,
            "argon2_memory_kb": settings.ARGON2_MEMORY_COST_KB,
            "vault_unlocked_in_ram": user.id in vault_ram_store._keys,
            "user_audit_events": audit_count,
            "verifier_blocked_outputs": blocked_count,
            "gdpr_account_delete_supported": True,
        }


@app.get("/.well-known/security.txt", response_class=PlainTextResponse, tags=["System"])
def security_txt():
    return (
        "Contact: mailto:security@hybridmind.local\n"
        "Preferred-Languages: en\n"
        "Policy: https://hybridmind.local/security-policy\n"
        "# Scope: Auth bypass, Vault leaks, Container escape.\n"
        "# Out-of-scope: Volumetric DDoS, testing against real user keys.\n"
    )


@app.api_route("/.env", methods=["GET", "POST"], include_in_schema=False)
@app.api_route("/admin-backup.sql", methods=["GET", "POST"], include_in_schema=False)
def honeypot_trap(request: Request):
    """Honeypot trap for automated scanners."""
    ip = request.client.host if request.client else "127.0.0.1"
    rate_limiter.ban_ip(ip, duration_seconds=900)
    return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": "Not found"})


app.include_router(auth_router)
app.include_router(vault_router)
app.include_router(containers_router)
app.include_router(verifier_router)
app.include_router(models_router)
app.include_router(orchestrator_router)
app.include_router(backup_router)
app.include_router(workgroups_router)
app.include_router(merger_router)
