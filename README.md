# eSIMGuard — AI-Resilient SM-DP+ Provisioning Firewall & Hardware Trust Layer

**BUILD 2036 (11th TiE Global Summit × Hack2skill) — Track 03: Digital Infrastructure**

## Problem & 2036 Vision
By 2036, physical SIM cards disappear—billions of smartphones, connected EVs, drones, smart-grid meters, and sovereign edge devices will rely on **eSIM / eUICC**. Yet two major threats undermine digital infrastructure today:
1. **AI-Accelerated SIM-Swap & LPA Hijacks:** Attackers use synthetic voice cloning and social engineering to trigger unauthorized `SM-DP+` profile downloads (`ES2+` / `ES9+`), bypassing SMS/OTP identity rails.
2. **Tampered TCA v3.1 Profiles:** Compromised supply-chain profiles introduce rogue JavaCard applets (`Application` AIDs), weak `AKAParameter` auth, `SecurityDomain` (`SCP02`) downgrades, or `EF.PLMNwAcT` roaming hijacks.

**eSIMGuard** inserts an **AI-Resilient Policy & Risk Gate** directly inside the `SM-DP+` provisioning pipeline and turns clean `eUICC` attestation into a verifiable **ES256 Hardware Trust Credential** for downstream Sovereign Cloud & Digital Public Infrastructure (DPI).

---

## System Architecture

![eSIMGuard System Architecture](docs/architecture.svg)

<details>
<summary>View Mermaid Source Diagram (GitHub Native)</summary>

```mermaid
flowchart LR
    MNO["MNO BSS"] -->|"ES2+ DownloadOrder"| SMDP["SM-DP+ Provisioning Firewall"]
    LPA["Device LPA / eUICC"] -->|"ES10b and ES9+ ECDSA P-256 Auth"| SMDP
    SMDP --> DET["Deterministic Gate: SGP.22 PKI + TCA v3.1 Linter"]
    SMDP --> AI["Gemini 4 Hydrogen Structured Risk Engine"]
    DET --> FUSE{"Hybrid Policy Gate"}
    AI --> FUSE
    FUSE -->|"ALLOW"| BPP["Release BoundProfilePackage + ES256 DPI Trust JWT"]
    FUSE -->|"QUARANTINE"| BLOCK["Abort BPP Release and Freeze EID"]
    BPP --> DPI["Sovereign DPI Service (/api/v1/trust/verify)"]
```

</details>

---

## Quickstart

### 1. Backend (Python 3.13 + FastAPI)
```bash
cp backend/.env.example backend/.env
# Add your GEMINI_API_KEY inside backend/.env
backend/.venv/bin/uvicorn app.main:app --app-dir backend --reload --port 8000
```

### 2. Frontend (React + Vite + Tailwind)
```bash
npm --prefix frontend run dev
```
Open `http://localhost:5173`.

### 3. Run Automated Tests
```bash
backend/.venv/bin/pytest -c backend/pytest.ini backend/tests/test_esimguard.py -v
```

---

## Enterprise Production Roadmap (Phase 2)
* **Enterprise Access & Tenant Isolation:** MNO Operator OIDC/SSO + mutual TLS (`mTLS`) on `ES2+`/`ES9+` interfaces, with PostgreSQL Row-Level Security (RLS) scoped by `mno_id`.
* **Persistent Audit & Backups:** Append-only cryptographic audit trail in managed PostgreSQL with automated encrypted WAL backups.
* **Privacy & Compliance:** Already hashes `EID` (`SHA-256`) and masks `ICCID` in DPI Trust Tokens and structured audit logs (DPDP Act / GDPR aligned).
* **Current MVP Safeguards:** In-memory sliding-window rate limiting (`30 req/min` per IP on `/api/v1/evaluate` and `/api/v1/copilot/chat`), live SOC telemetry (`/api/v1/metrics`), 20s bounded LLM timeout, and deterministic offline fallback.

---

## Incremental AI Nuances Doc & PDF Generator (For Developers)

eSIMGuard includes an incremental developer learning log in `docs/ai_nuances.json` and a CLI generator in `tools/ai_doc_generator.py` that builds both Markdown and a formatted **PDF Study Guide** (`docs/eSIMGuard_AI_Nuances_Guide.pdf`).

```bash
# List all recorded AI nuances
backend/.venv/bin/python tools/ai_doc_generator.py list

# Record a new nuance incrementally
backend/.venv/bin/python tools/ai_doc_generator.py add \
  --title "Your AI Concept" \
  --category "Architecture" \
  --java-analogy "Equivalent Java pattern..." \
  --core-concept "How it works..." \
  --where-used "backend/app/..." \
  --code-snippet "..." \
  --pitfall "What fails in prod -> Fix"

# Rebuild Markdown + PDF on request
backend/.venv/bin/python tools/ai_doc_generator.py build
```
