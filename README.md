# eSIMGuard — AI-Resilient SM-DP+ Provisioning Firewall & Hardware Trust Layer

**BUILD 2036 (11th TiE Global Summit × Hack2skill) — Track 03: Digital Infrastructure**  
**Live Deployment:** https://esimguard-ai.onrender.com

---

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
    SMDP --> AI["Gemini 3.5 Flash-Lite Structured Risk Engine"]
    DET --> FUSE{"Hybrid Policy Gate"}
    AI --> FUSE
    FUSE -->|"ALLOW"| BPP["Release BoundProfilePackage + ES256 DPI Trust JWT"]
    FUSE -->|"QUARANTINE"| BLOCK["Abort BPP Release and Freeze EID"]
    BPP --> DPI["Sovereign DPI Service (/api/v1/trust/verify)"]
```

</details>

---

## Security & AI Guardrails Implemented
* **SGP.22 & TCA v3.1 Deterministic Invariants:** Real ECDSA P-256 CI → SM-DP+ / eUICC mutual challenge-response (`SGP22-PKI-001`), EID swap velocity checks (`SGP22-VEL-002`), cross-interface EID/ICCID binding & replay protection (`SGP22-BIND-004`), and DER/TLV Profile Element inspection (`TCA-HDR-001` through `TCA-DIFF-006`).
* **Adversarial AI Guardrails:** Pre-LLM prompt-injection & XML-breakout detection (`SGP22-INJ-003`), constrained JSON Schema outputs, post-LLM PE grounding & score-verdict reconciliation, Copilot policy/key-exfiltration refusal (`copilot-policy-guardrail`), PII/EID redaction, 20s timeout fallback, and proxy-aware `30 req/min` rate limiting.
* **Verifiable DPI Hardware Trust:** Mints `ES256` JWTs (`IAL3_HARDWARE_EUID`) with SHA-256 hashed EIDs and TCA profile digests verifiable at `POST /api/v1/trust/verify`.

---

## Quickstart (Local & Docker/Render)

### 1. Local Backend (Python 3.13 + FastAPI)
```bash
cp backend/.env.example backend/.env
# Add your GEMINI_API_KEY inside backend/.env
backend/.venv/bin/uvicorn app.main:app --app-dir backend --reload --port 8000
```

### 2. Local Frontend (React 19 + Vite + Tailwind)
```bash
npm --prefix frontend run dev
```
Open `http://127.0.0.1:5173`.

### 3. Unified Docker / Render Deployment
Uses [Dockerfile](Dockerfile) and [render.yaml](render.yaml) (`plan: free`, single-worker `--workers 1` preserving ephemeral ECDSA keys and in-memory session state). Set `GEMINI_API_KEY` in Render environment variables and health-check `/api/health`.

### 4. Run Automated Tests (`12/12`)
```bash
backend/.venv/bin/pytest -c backend/pytest.ini backend/tests/test_esimguard.py -v
```

---

## Phase 2: Carrier-Scale Production Roadmap
While the current MVP runs as a single-worker (`--workers 1`) unified container on Render, the Phase-2 engineering backlog in [docs/PRODUCTION_ROADMAP_ISSUES.md](docs/PRODUCTION_ROADMAP_ISSUES.md) (with ready-to-file GitHub templates in [.github/ISSUE_TEMPLATE/production_feature.md](.github/ISSUE_TEMPLATE/production_feature.md)) covers horizontal carrier scaling:
1. **Redis Shared State:** Move `SESSION_STORE`, `SEEN_TRANSACTIONS`, sliding-window rate limits, and SOC metrics out of RAM to support multi-pod scaling.
2. **KMS/HSM `ES256` Signing + JWKS:** Persist Trust Broker ECDSA keys in KMS/Vault and expose `/.well-known/jwks.json` for stateless DPI verification.
3. **PostgreSQL Audit Ledger & WAL Backups:** Durable audit trail and golden TCA baselines with Row-Level Security (`mno_id`) and encrypted WAL backups.
4. **Full ASN.1 Compiler & SGP.32 IoT:** Compile official TCA v3.1 schemas via `asn1tools` and support GSMA SGP.32 (`eIM`) IoT fleet provisioning.
5. **Async Forensic Queue, Enterprise Auth & AI Evals:** Decouple deep `gemini-4-hydrogen` forensics, add OIDC/mTLS/OpenTelemetry, and run a 50+ scenario adversarial AI eval harness in CI.

---

## Docs & Resources
* **Phase-2 Backlog & `gh` Issue Script:** [docs/PRODUCTION_ROADMAP_ISSUES.md](docs/PRODUCTION_ROADMAP_ISSUES.md)
* **Pitch & Demo Script:** [docs/SUBMISSION_PITCH_AND_DEMO.md](docs/SUBMISSION_PITCH_AND_DEMO.md)
* **Developer AI Study Guide:** Generated via `backend/.venv/bin/python tools/ai_doc_generator.py build` → [docs/eSIMGuard_AI_Nuances_Guide.pdf](docs/eSIMGuard_AI_Nuances_Guide.pdf)
