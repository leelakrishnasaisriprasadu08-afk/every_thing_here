# 📋 HybridMind — Execution & Discussion Log (`STEPS.md`)

> **Rule:** Update this file on **every prompt execution** with both:
> 1. **What we discussed & decided**
> 2. **What was executed, changed, and verified**

---

## Session 1 — 2026-11-29

### Step 1: Core Idea & Vision (HybridMind)
- **Discussed:**
  - Designing an automation service that connects **local AI models** (Ollama, local image/code models) and **online/cloud AI models** (OpenAI, Gemini, Anthropic) at the same time.
  - Grouping user work into parallel **Work Groups** (Code, Writing, Research, Creative, QA) managed by an **Orchestrator Brain**, **Smart Router**, **Shared Context/Memory**, and **Merge Brain**.
- **Executed:**
  - Created initial architecture & future-of-AI concept (`hybrid-ai-orchestrator.md`, `hybridmind-deep-design.md`).

### Step 2: Boxed Model Containers & User Control Plane
- **Discussed:**
  - Giving every model its own **sandboxed container** with boxed parameters (temperature, token limits, memory scope, allowed/denied tools, data privacy scope, budget caps, output rules, and audit logs).
  - Requiring **user-approved instructions** via a **User Control Plane** so models never run blind.
- **Executed:**
  - Designed the full container lifecycle state machine, 7 safety walls, container templates, and controlled message bus (`hybridmind-container-system.md`).

### Step 3: Core Principles & 10-Phase Roadmap
- **Discussed:**
  - Locked the **4 Non-Negotiable Principles**:
    1. **Data First** (Class 0–3 classification, zero plaintext secrets)
    2. **Zero Trust** (verify every user, device, session, and internal call)
    3. **Malicious File Verifier** (scan/sandbox model outputs before they touch user data)
    4. **User Sovereignty & Multi-Step Auth**
  - Agreed to build step-by-step across **10 Phases** (Phase 0 → Phase 10).
- **Executed:**
  - Created project foundation & 10-phase roadmap (`hybridmind-foundation.md`).

### Step 4: Phase 0 — Tech Stack & Local-First Split
- **Discussed & Decided:**
  - **Backend:** Python 3.12 + FastAPI
  - **Target User:** Individual Developers
  - **Deployment:** Local-First (`127.0.0.1` binding by default)
  - **Database Split:** Local SQLite (+ ChromaDB later) for Class 0/1 private data so it works 100% offline; optional Supabase sync/identity layer.
- **Executed:**
  - Locked Phase 0 ADR (`phase-0-architecture.md`).

### Step 5: Phase 1 & Flood/Ethical-Hacker Controls
- **Discussed:**
  - Multi-step Registration & Login (Argon2id + Email Verification + TOTP MFA + Backup Codes + Trusted Device Check + Rotating Refresh Tokens).
  - **5-Layer Traffic Flood & Ethical Hacker Defense:** `127.0.0.1` binding, `1 MB` payload gate, multi-bucket rate limiting (`auth`, `vault_write`, `ai_proxy`, `read`), backpressure/cost circuit breaker, honeypot traps (`/.env`, `/admin-backup.sql`), and `/.well-known/security.txt`.
- **Executed:**
  - Documented Phase 1 (`phase-1-data-and-auth.md`) and Traffic/Abuse Control (`security-traffic-and-abuse-control.md`).

### Step 6: Phase 2 — Encrypted API Key Vault & Breach Containment
- **Discussed:**
  - **Golden Rule:** Model containers **never** receive raw API keys; all cloud calls go through a **Just-In-Time (JIT) API Proxy**.
  - **Breach Containment (if Phase 1 is bypassed):**
    1. JWT cannot derive the Master Vault Key (`MVK`) — only the user's raw password + Argon2id salt can.
    2. Vault is **write-only** (no endpoint ever returns raw keys).
    3. Device + IP pinning wipes `MVK` from RAM and revokes sessions on mismatch.
    4. Step-up TOTP required for every key mutation.
    5. Container scoping + monthly USD caps + rate limits stop API balance drain.
- **Executed:**
  - Documented Phase 2 (`phase-2-api-vault.md`).

### Step 7: Build `backend/` (Phase 0–2) + `tesing_data/` + Pytest Verification
- **Executed:**
  - Created `backend/` with virtual environment (`backend/.venv`) and pinned dependencies (`backend/requirements.txt`).
  - Implemented `backend/app/core/` (`config.py`, `security.py`, `rate_limit.py`), `backend/app/db/` (`database.py`, `models.py`), `backend/app/auth/` (`schemas.py`, `service.py`, `router.py`), `backend/app/vault/` (`schemas.py`, `service.py`, `router.py`), and `backend/app/main.py`.
  - Created `tesing_data/` (`users.json`, `api_keys.json`, `attack_payloads.json`, `container_prompts.json`).
  - Ran `.\.venv\Scripts\pytest.exe -v tests/test_phase1_phase2.py` → **7/7 passed** (after updating `.local` test emails to `.dev` for RFC `EmailStr` validation and adding a deterministic TOTP clock helper).
  - Created `.gitignore` and pushed 25 files (`853d805`) to `origin/main`.

### Step 8: Project Documentation (`README.md` & `STEPS.md`)
- **Discussed:**
  - User requested `README.md` and `STEPS.md` to track both discussions and executional updates on every prompt going forward.
- **Executed:**
  - Created `README.md` and `STEPS.md` in repo root, and pushed to `origin/main` (`775ce80`).

### Step 9: Phase 3 Discussion — Boxed Model Containers & User Control Plane
- **Discussed:**
  - Designing `MODEL_CONTAINERS` (boxed parameters: model params, tool firewall, privacy scope, redaction rules, budget caps, timeout) and `CONTAINER_INSTRUCTIONS` (User Control Plane approval queue).
  - User locked 4 decisions:
    1. **Requirement-Driven Study & Approval:** Users must study the requirements + sanitized review card (`studied_confirmed=True`), mark approved/rejected, and submit before execution.
    2. **Dynamic Container Modes:** Container mode (`strict_manual`, `staged_review`, `batch_group`, `auto_monitored`) adapts automatically to `data_quantity`, `data_quality`, and `data_value`.
    3. **Starter Templates:** Include 4 pre-built templates (`private_code_assistant`, `creative_cloud_writer`, `research_analyst`, `local_image_generator`).
    4. **v1 Isolation:** In-process Python Async Sandbox + Tool Firewall (zero Docker dependency for local-first devs).
- **Executed:**
  - Added `ModelContainer` and `ContainerInstruction` ORM tables in `backend/app/db/models.py`.
  - Built `backend/app/containers/` (`templates.py`, `redactor.py`, `schemas.py`, `service.py`, `router.py`) and registered `/containers/*` in `backend/app/main.py`.
  - Added Phase 3 datasets in `tesing_data/` (`containers.json`, `requirements_tasks.json`).
  - Added `backend/tests/test_phase3_containers.py` and ran `.\.venv\Scripts\pytest.exe -v tests/` → **10/10 passed** (Phases 1, 2, and 3).
  - Updated `README.md` & `STEPS.md`, and pushed to `origin/main` (`9f02244`).

### Step 10: Code & Syntax Explanation (`EXPLANATION.md`)
- **Discussed:**
  - User requested a dedicated explanation document covering every step's code, Python/FastAPI/Crypto syntax, and *why* each design choice was made over alternatives.
- **Executed:**
  - Created `EXPLANATION.md` in repo root covering Phases 0–3 (`BaseSettings`, SQLite WAL/FK pragmas, middleware, sliding-window `deque` rate limiter, `Argon2id` + `bytearray` RAM zeroing, TOTP replay guard, refresh family revocation, `AES-256-GCM` + `AAD`, pre-flight `subn` redactor, dynamic container modes, and default-deny tool firewall).
  - Updated `STEPS.md` and pushed to `origin/main`.
