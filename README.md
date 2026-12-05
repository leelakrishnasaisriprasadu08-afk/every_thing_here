# 🧠 HybridMind — Local-First Zero-Trust AI Work Orchestrator

> **Core Idea:** A single intelligent, security-hardened layer that bridges **local AI models** (Ollama, local image/code models) and **cloud AI models** (OpenAI, Gemini, Anthropic) inside **boxed, user-controlled containers** — grouping and orchestrating multi-step work safely.

---

## ⚖️ The 4 Core Principles

1. **Data First:** Every feature starts with what data it touches (Class 0–3). Class 0 secrets (API keys, passwords) are never stored in plaintext, never logged, and zeroed in RAM immediately after use.
2. **Zero Trust:** Nothing is trusted by default. Every request, device, session, and container call is verified.
3. **Malicious Prevention:** All model outputs and generated files pass through a multi-step Verifier before touching user systems.
4. **User Sovereignty:** Multi-step authentication (Argon2id + Email Verification + TOTP MFA + Device Pinning) and explicit user instruction approval protect the user's data and workstation.

---

## 🏗️ Project Structure

```text
every_thing_here/
├── README.md                    # Project overview & quickstart
├── .gitignore                   # Excludes .venv, node_modules, local DBs, and private notes
├── frontend/                    # Phase 9: Vite + Vanilla JS HybridMind Control Plane UI
│   ├── package.json             # Vite scripts (npm run dev / npm run build)
│   ├── vite.config.js           # 127.0.0.1:5173 + /api proxy to FastAPI
│   ├── index.html               # Dark-lime glassmorphic Control Plane & FAQ
│   └── src/
│       ├── styles.css
│       └── main.js              # Wired to Auth, Blind Vault, Cost Graph, Containers, Compared Path, Verifier
├── backend/                     # Python 3.12 + FastAPI local-first backend
│   ├── requirements.txt         # Pinned dependencies
│   ├── app/
│   │   ├── main.py              # FastAPI app, security perimeter, honeypots, security.txt
│   │   ├── core/                # Config (127.0.0.1), Argon2id/AES-GCM crypto, rate limiter
│   │   ├── db/                  # Local SQLite engine & Data-First ORM models
│   │   ├── auth/                # Phase 1: Multi-step auth, MFA, device & IP pinning
│   │   ├── vault/               # Phase 2: Encrypted API Key Vault & JIT Proxy
│   │   ├── containers/          # Phase 3: Boxed containers, redactor, study-approval plane
│   │   ├── verifier/            # Phase 4: Malicious file & output Verifier (AST, magic-bytes)
│   │   ├── models_hub/          # Phase 5: Local Ollama & Cloud (OpenAI/Gemini/Anthropic) adapters
│   │   ├── orchestrator/        # Phase 6: 12-model cap, checkpointed progress & failover handoff
│   │   ├── backup/              # Encrypted online backup export & offline restore
│   │   ├── workgroups/          # Phase 7: Parallel Work Groups, RAM Guard & Controlled Bus
│   │   └── merger/              # Phase 8: Merge Brain, Conflict Resolution & Quality Gate
│   └── tests/
│       ├── test_phase1_phase2.py
│       ├── test_phase3_containers.py
│       ├── test_phase4_verifier.py
│       ├── test_phase5_models_hub.py
│       ├── test_phase6_orchestrator_and_backup.py
│       ├── test_phase7_workgroups.py
│       ├── test_phase8_merger.py
│       └── test_phase10_hardening.py
└── tesing_data/                 # Structured test datasets for automated & manual runs
    ├── users.json
    ├── api_keys.json
    ├── attack_payloads.json
    ├── container_prompts.json
    ├── containers.json
    ├── requirements_tasks.json
    ├── verifier_samples.json
    ├── models_hub_samples.json
    ├── orchestrator_failover.json
    ├── workgroups_samples.json
    └── merger_samples.json
```

---

## 🚀 Local-First Quickstart

### 1. Create Virtual Environment & Install Dependencies
```powershell
python -m venv backend\.venv
backend\.venv\Scripts\pip.exe install -r backend\requirements.txt
```

### 2. Run the Security & Functional Test Suite
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v tests/test_phase1_phase2.py
```

### 3. Start the Local Server (`127.0.0.1:8000` only)
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

### 4. Start the Control Plane Web UI (`127.0.0.1:5173`)
```powershell
cd frontend
npm install
npm run dev
```

Interactive API docs are available locally at `http://127.0.0.1:8000/docs` and the Web UI at `http://127.0.0.1:5173`.

---

## 🗺️ Build Roadmap Status

- [x] **Phase 0:** Architecture & Tech Stack (Python FastAPI, Local-First, Individual Devs)
- [x] **Phase 1:** Data Layer & Multi-Step Auth (Argon2id, TOTP MFA, Device Pinning, Refresh Rotation)
- [x] **Phase 2:** Encrypted API Key Vault & JIT Proxy (RAM-only MVK, AES-256-GCM + AAD, Breach Containment)
- [x] **Phase 3:** Boxed Model Containers & User Control Plane (Dynamic Modes, Redactor, Study & Approve)
- [x] **Phase 4:** Malicious File & Output Verifier (Magic-Bytes, Python AST, Quarantine & HMAC Sign)
- [x] **Phase 5:** Local (Ollama) & Cloud Model Integration (`httpx` adapters, header-only keys, health check)
- [x] **Phase 6:** Orchestrator Brain (Max 12 Models, Checkpointed Failover Handoff, Cost Graph, Encrypted Online Backup)
- [x] **Phase 7:** Work Groups & Controlled Message Bus (Pub/Sub Contracts, Bus Poisoning Defense, Parallel Runs)
- [x] **Phase 8:** Merge Brain & Output Packaging (Conflict Resolution, Quality Gate, Final Verifier)
- [x] **Phase 9:** User Control Plane UI (Vite Dark-Lime Console, Cost Graph, Study-Approve, Compared Path)
- [x] **Phase 10:** Hardening, Audit & Launch (CSP/Security Headers, `/system/security-audit`, GDPR Cascade Delete `DELETE /auth/account`)
