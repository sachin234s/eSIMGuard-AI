# eSIMGuard — BUILD 2036 Submission Pitch, Impact Case & Demo Script

**Event:** BUILD 2036 (11th TiE Global Summit × Hack2skill)  
**Track:** Track 03 — Digital Infrastructure (`DPI`, `Cybersecurity`, `Cloud`, `Trust`)  
**Repository:** https://github.com/sachin234s/eSIMGuard-AI  

---

## 1. Problem Statement (Why This Matters Toward 2036)
By 2036, physical SIM cards are obsolete—billions of smartphones, connected EVs, autonomous drones, smart-grid meters, and sovereign edge devices will rely on **eSIM / iSIM (eUICC)** provisioned remotely over **GSMA SGP.22 / SGP.32 SM-DP+** servers.

Yet two critical vulnerabilities break trust in our digital rails:
1. **AI-Accelerated SIM-Swap & LPA Hijacks:** Fraudsters combine synthetic voice cloning and social engineering on carrier support channels to trigger unauthorized `SM-DP+` profile downloads (`ES2+` / `ES9+`), hijacking victim identities and bypassing SMS OTPs across banking, Aadhaar/DigiLocker, and enterprise logins.
2. **Supply-Chain & Rogue TCA v3.1 Profile Tampering:** Compromised or misconfigured profile packages introduce unauthorized JavaCard `Application` AIDs with privilege escalation (`ADMIN_OTA_PUSH`, `CONTACTLESS_CLF`), `SecurityDomain` (`SCP02`) downgrades, disabled `AKAParameter` SQN replay protection, or `EF.PLMNwAcT` roaming hijacks.

---

## 2. Solution: eSIMGuard
**eSIMGuard** embeds an **AI-Resilient Provisioning Firewall & Hardware Trust Broker** directly inside the `SM-DP+` pipeline:
1. **Deterministic Gate (0% Hallucination):** Validates GSMA `CI → SM-DP+ & eUICC` ECDSA P-256 mutual authentication (`euiccSignature1` / `serverSignature1`) and runs a strict **TCA v3.1 Profile Element linter** + golden baseline diff across ASN.1/DER TLV structures.
2. **Gemini AI Semantic Gate:** Correlates `ES2+` order provenance (`APP` vs. `SUPPORT_OVERRIDE`), `ES9+` geo/ASN velocity, EID swap history, and profile mutations using **constrained JSON Schema structured outputs** and **XML-delimited prompt-injection isolation**, backed by a **20s bounded timeout** and **offline heuristic fallback**.
3. **Verifiable Hardware Trust Rail for DPI:** Only when `ALLOW`ed does the `SM-DP+` release the `BoundProfilePackage`—and simultaneously mints a short-lived **`ES256` Hardware-Anchored Trust JWT (`IAL3_HARDWARE_EUID`)** containing `SHA-256(EID)` and the clean TCA profile digest, enabling Sovereign Cloud / DPI apps to replace vulnerable SMS OTPs.

---

## 3. Impact Case & Business Model (TiE Investor Lens)
* **Target Customers:**
  1. **Telecom Operators (MNOs / MVNOs) & SM-DP+ Vendors:** SaaS/on-prem firewall protecting consumer & IoT eSIM provisioning pipelines.
  2. **Sovereign Cloud, Smart-City & Critical IoT Operators:** Protecting smart meters, connected EVs, and defense/gov endpoints against rogue profile injection.
  3. **DPI & Identity Platforms:** Consuming `ES256` Hardware Trust Tokens (`POST /api/v1/trust/verify`) to eliminate SIM-swap OTP fraud.
* **Unit Economics & ROI:**
  * A single prevented corporate/VIP SIM-swap or IoT fleet compromise saves ₹5L–₹5Cr+ in fraud liability and incident response.
  * Priced as **₹1–₹3 per protected eSIM provisioning event** (or enterprise annual SLA per SM-DP+ instance), making it >90% cheaper than downstream fraud losses while adding <5–6 seconds to one-time profile activation.
* **Privacy-by-Design (DPDP Act / GDPR Ready):** Raw `EID`s are SHA-256 hashed and `ICCID`s are masked inside minted DPI Trust Tokens and structured audit logs.

---

## 4. 90-Second Live Demo Video Script (Record at `http://127.0.0.1:5173/`)

* **0:00–0:15 (Hook & Architecture):**  
  *"By 2036, billions of phones, EVs, and IoT sensors run on eSIM—yet AI-powered SIM swaps and rogue profile injections threaten the digital rails underneath DPI. Meet **eSIMGuard**: an AI-resilient SM-DP+ provisioning firewall."*  
  Show the header (`gemini-3.5-flash-lite LIVE`) and the live SOC Telemetry strip.
* **0:15–0:35 (Scenario 1 — Clean Provisioning + Hardware DPI Token):**  
  Point to **Scenario 1 (`ALLOW`)**: show the 6-step `ES2+ → ES10b → ES9+ → TCA-LINT → AI-GATE → DPI-TRUST` trace with ECDSA P-256 PKI verified. Click **`DPI Hardware Trust`** → **`Verify Token on Sovereign DPI Service`** to show the green `IAL3_HARDWARE_EUID` signature verification.
* **0:35–0:55 (Scenario 2 — AI Social-Engineered SIM-Swap Hijack):**  
  Click **`2. AI SIM-Swap Hijack`**. Show `ES2+ (IN, SUPPORT_OVERRIDE)` colliding with `ES9+ (RO, VPS ASN)` and `3 swaps in 48h`—eSIMGuard flags **`QUARANTINE`** and **aborts `GetBoundProfilePackage` before the profile ever touches the eUICC**.
* **0:55–1:25 (Scenario 3 — Rogue TCA v3.1 Profile & Stateful SOC Copilot):**  
  Click **`3. Rogue TCA v3.1 Profile`**, switch to **`TCA v3.1 Inspector`**, and show the 4 mutated elements vs. Golden Baseline (`SCP02` downgrade, disabled `SQN`, `EF.PLMNwAcT` override, and `ShadowInterceptApplet`). Switch to **`AI Risk & Copilot`**, click **`Why was this verdict chosen?` → `Ask`**, and show the live Gemini Copilot citing exact `PE` IDs and rules.
* **1:25–1:35 (Close):**  
  *"eSIMGuard turns GSMA SGP.22 and TCA v3.1 from a vulnerability surface into the verifiable hardware trust rail for 2036 Digital Public Infrastructure. Thank you!"*
