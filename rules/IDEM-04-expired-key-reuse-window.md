---
id: IDEM-04
title: Expired Key Reuse Window Boundary
verdict: HOLD_EXPIRED_KEY
owner: payments-platform
source: https://github.com/HiveForensics-AI/knolo-core/issues/294
review_by: 2027-06-30
---

**IDEM-04 — Expired Key Reuse Window Boundary (`HOLD_EXPIRED_KEY`)**

**Contract Rule:**
Idempotency replay windows use the strict half-open validity interval
`[createdAtMs, expiresAtMs)`. Once the request timestamp satisfies
`nowMs >= expiresAtMs` — including the exact boundary `nowMs === expiresAtMs` —
the idempotency key is outside its guaranteed deduplication window.

- Silently serving an expired cached response can hide a genuinely new payment
  or return stale settlement state after retention rotation.
- Silently executing an expired key as brand new can cause a delayed client
  retry to double-execute after a network partition longer than the TTL.

**Required Verdict:**
When an incoming request presents a known key within the same scope at
`nowMs >= expiresAtMs` (or a stale `IN_FLIGHT` lock past its lease), the
evaluator MUST fail closed with `HOLD_EXPIRED_KEY` rather than silently
replaying or silently re-executing.

**Operator Action:**
Direct the client to reconcile the original transaction status by business
reference before issuing a new request with a freshly generated
`Idempotency-Key`.
