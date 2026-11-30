---
name: Production Feature / Scale Track
about: Track a Phase-2 production hardening, carrier-scale, or AI evaluation improvement for eSIMGuard
title: "[PROD-FEAT] "
labels: enhancement, production-roadmap
---

## Problem / Scaling Bottleneck
Describe why the current single-instance MVP approach limits scale, security, or telecom spec coverage.

## Proposed Solution
Outline the target architecture (e.g., Redis, KMS/JWKS, PostgreSQL RLS, SGP.32 eIM, OpenTelemetry).

## Security & AI Guardrail Considerations
- Does this preserve fail-closed deterministic invariants?
- Are keys/PII masked or kept in KMS/HSM?

## Acceptance Criteria
- [ ] Implementation complete
- [ ] Unit & load/integration tests added
- [ ] `docs/ai_nuances.json` / documentation updated if AI behavior changed
