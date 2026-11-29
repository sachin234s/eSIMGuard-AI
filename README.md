# eSIMGuard — AI-Resilient SM-DP+ Provisioning Firewall & Hardware Trust Layer

**BUILD 2036 (11th TiE Global Summit × Hack2skill) — Track 03: Digital Infrastructure**

## Problem & 2036 Vision
By 2036, physical SIM cards disappear—billions of smartphones, connected EVs, drones, smart-grid meters, and sovereign edge devices will rely on **eSIM / eUICC**. Yet two major threats undermine digital infrastructure today:
1. **AI-Accelerated SIM-Swap & LPA Hijacks:** Attackers use synthetic voice cloning and social engineering to trigger unauthorized `SM-DP+` profile downloads (`ES2+` / `ES9+`), bypassing SMS/OTP identity rails.
2. **Tampered TCA v3.1 Profiles:** Compromised supply-chain profiles introduce rogue JavaCard applets (`Application` AIDs), weak `AKAParameter` auth, `SecurityDomain` (`SCP02`) downgrades, or `EF.PLMNwAcT` roaming hijacks.

**eSIMGuard** inserts an **AI-Resilient Policy & Risk Gate** directly inside the `SM-DP+` provisioning pipeline and turns clean `eUICC` attestation into a verifiable **ES256 Hardware Trust Credential** for downstream Sovereign Cloud & Digital Public Infrastructure (DPI).

## System Architecture

```mermaid
flowchart LR
    MNO["MNO BSS"] -->|ES2+ DownloadOrder| SMDP["SM-DP+ Provisioning Firewall"]
    LPA["Device LPA / eUICC"] -->|ES10b & ES9+ ECDSA P-256 Auth| SMDP
    SMDP --> DET["Deterministic Gate (SGP.22 PKI + TCA v3.1 Linter)"]
    SMDP --> AI["Gemini 4 Hydrogen Structured Risk Engine"]
    DET --> FUSE{"Defense-in-Depth Gate"}
    AI --> FUSE
    FUSE -->|ALLOW| BPP["Release BoundProfilePackage + ES256 DPI Trust JWT"]
    FUSE -->|QUARANTINE| BLOCK["Block BPP & Freeze EID"]
    BPP --> DPI["Sovereign DPI / Cloud Service (/api/v1/trust/verify)"]
```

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
