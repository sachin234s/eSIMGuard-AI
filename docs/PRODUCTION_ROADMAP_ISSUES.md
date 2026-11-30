# eSIMGuard — Production Roadmap & GitHub Feature Backlog

This backlog captures all Phase-2 upgrades required to evolve **eSIMGuard** from the single-instance Option-A Render MVP (`--workers 1`) into a carrier-grade, horizontally scalable SM-DP+ & DPI trust platform.

---

## Future Improvement Tracks (Recommended GitHub Issues)

### Issue 1: `[PROD-FEAT] Move In-Memory State to Redis for Horizontal Scaling`
* **Labels:** `enhancement`, `scale`, `backend`
* **Why:** Currently `SESSION_STORE`, `SEEN_TRANSACTIONS`, `rate_limiter`, and `soc_metrics` live in Python process RAM, limiting deployment to `--workers 1`.
* **Scope:**
  * Replace `SESSION_STORE` with Redis hash/JSON entries (`TTL = 1h`).
  * Replace `SEEN_TRANSACTIONS` with atomic `SET NX EX` replay-protection keys.
  * Implement Redis Lua-scripted sliding-window rate limiter + atomic `INCR` SOC telemetry counters.
* **Acceptance Criteria:** Multi-worker (`--workers 4`) and multi-pod Render/Cloud Run scaling passes load tests with zero `404 Unknown session_id` or split rate-limit buckets.

### Issue 2: `[PROD-FEAT] KMS/HSM-Backed ES256 Signing & Public JWKS Endpoint`
* **Labels:** `enhancement`, `security`, `crypto`
* **Why:** `Sgp22CryptoAuthority` generates ephemeral ECDSA P-256 keys at startup; restarts or multiple workers invalidate previously minted DPI Trust Tokens.
* **Scope:**
  * Load/sign DPI Trust JWTs using GCP KMS, AWS KMS, or HashiCorp Vault ECDSA P-256 keys with `kid` rotation.
  * Expose `GET /.well-known/jwks.json` so downstream Sovereign DPI services verify tokens statelessly without calling `/api/v1/trust/verify`.
* **Acceptance Criteria:** Tokens minted before a container restart or across pods verify cleanly against `/.well-known/jwks.json`.

### Issue 3: `[PROD-FEAT] PostgreSQL Audit Ledger with Row-Level Security (RLS) & WAL Backups`
* **Labels:** `enhancement`, `database`, `compliance`
* **Why:** Carrier SOC teams and DPDP/GDPR auditors require durable, tamper-evident audit trails and multi-MNO tenant isolation.
* **Scope:**
  * Persist provisioning verdicts, deterministic rule hits, and hashed EIDs in PostgreSQL.
  * Enforce PostgreSQL RLS policies scoped by `mno_id`.
  * Enable automated encrypted WAL backups + configurable PII retention window.

### Issue 4: `[PROD-FEAT] Full ASN.1 DER/PER TCA v3.1 Compiler & GSMA SGP.32 IoT Support`
* **Labels:** `enhancement`, `telecom`, `tca-v3.1`
* **Why:** Current `tca_parser.py` decodes simplified DER/TLV + JSON test payloads; real MNO profile generators emit binary ASN.1 DER/PER TCA v3.1 packages and SGP.32 (`eIM`) IoT flows.
* **Scope:**
  * Integrate `asn1tools` compiled against official TCA eUICC Profile Package v3.1 ASN.1 schemas.
  * Add GSMA SGP.32 (`ESipa` / `eIM`) batch IoT fleet provisioning inspection.

### Issue 5: `[PROD-FEAT] Async Forensic Queue & Load-Shedding Circuit Breaker`
* **Labels:** `enhancement`, `performance`, `ai`
* **Why:** Under high burst traffic (e.g., 500+ IoT activations/sec), synchronous Gemini calls can hit free/paid RPM caps.
* **Scope:**
  * Keep deterministic `SGP.22 PKI + TCA v3.1` inline (`<5ms` p99).
  * Queue ambiguous `STEP_UP_AUTH` / `QUARANTINE` deep forensic summaries to Redis/RQ or Cloud Tasks using `gemini-4-hydrogen` asynchronously.
  * Add explicit circuit breaker opening to local heuristic scoring after N consecutive LLM timeouts/429s.

### Issue 6: `[PROD-FEAT] MNO Enterprise SSO (OIDC), mTLS ES2+/ES9+, & OpenTelemetry`
* **Labels:** `enhancement`, `observability`, `auth`
* **Why:** Production SM-DP+ deployments require authenticated SOC operator access and standard Prometheus/OTel metrics.
* **Scope:**
  * Add OIDC SSO + RBAC (`SOC_ANALYST`, `MNO_ADMIN`) for the React console and mTLS client-cert verification on `ES2+`/`ES9+`.
  * Export OpenTelemetry spans + Prometheus `/metrics` (`esimguard_evaluations_total`, `esimguard_ai_latency_ms`, `esimguard_quarantines_total`).

### Issue 7: `[PROD-FEAT] Automated AI Eval & Adversarial Red-Team Harness`
* **Labels:** `enhancement`, `ai-evals`, `testing`
* **Why:** Model or prompt updates can silently shift false-positive/false-negative rates.
* **Scope:**
  * Build a golden eval suite of 50+ labeled telecom attacks (SIM-swaps, rogue TCA applets, prompt-injection variants, benign roamers).
  * Run in GitHub Actions CI gating PR merges on `>=98%` quarantine recall on critical attacks and `<=2%` false-quarantine rate on clean profiles.

---

## Quick Script to Raise All 7 Issues in GitHub (`gh` CLI)

Once [GitHub CLI (`gh`)](https://cli.github.com/) is installed and authenticated (`gh auth login`), run:

```bash
gh repo set-default sachin234s/eSIMGuard-AI

gh issue create --title "[PROD-FEAT] Move In-Memory State to Redis for Horizontal Scaling" --label "enhancement" --body "Replace RAM-bound SESSION_STORE, SEEN_TRANSACTIONS, rate_limiter, and soc_metrics with Redis so eSIMGuard scales across multiple Uvicorn workers and Render pods. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-1."
gh issue create --title "[PROD-FEAT] KMS/HSM-Backed ES256 Signing & Public JWKS Endpoint" --label "enhancement" --body "Persist Trust Broker ECDSA P-256 keys in KMS/Vault and expose /.well-known/jwks.json for stateless DPI token verification. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-2."
gh issue create --title "[PROD-FEAT] PostgreSQL Audit Ledger with RLS & Encrypted WAL Backups" --label "enhancement" --body "Add durable audit log persistence in Postgres with mno_id Row-Level Security and encrypted WAL backups. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-3."
gh issue create --title "[PROD-FEAT] Full ASN.1 DER/PER TCA v3.1 Compiler & GSMA SGP.32 IoT Support" --label "enhancement" --body "Compile official TCA v3.1 ASN.1 schemas via asn1tools and add SGP.32 eIM IoT provisioning inspection. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-4."
gh issue create --title "[PROD-FEAT] Async Forensic Queue & Load-Shedding Circuit Breaker" --label "enhancement" --body "Decouple deep gemini-4-hydrogen forensics from inline <5ms deterministic SM-DP+ gating and add a circuit breaker. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-5."
gh issue create --title "[PROD-FEAT] MNO Enterprise SSO (OIDC), mTLS ES2+/ES9+, & OpenTelemetry" --label "enhancement" --body "Add OIDC/RBAC for SOC console, mTLS for telecom interfaces, and OTel/Prometheus observability. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-6."
gh issue create --title "[PROD-FEAT] Automated AI Eval & Adversarial Red-Team Harness" --label "enhancement" --body "Create a 50+ scenario CI eval harness tracking precision/recall across prompt-injection, SIM-swap, and TCA tampering cases. See docs/PRODUCTION_ROADMAP_ISSUES.md#issue-7."
```
