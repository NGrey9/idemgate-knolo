---
id: IDEM-03
title: Safe Terminal Replay Within TTL
verdict: REPLAY_CACHED
owner: payments-platform
source: https://github.com/HiveForensics-AI/knolo-core/issues/294
review_by: 2027-06-30
---

**IDEM-03 — Safe Terminal Replay Within TTL (`REPLAY_CACHED`)**

**Contract Rule:**
A cached terminal response (`COMPLETED` or `FAILED_TERMINAL`) MAY be replayed
to a retrying caller if and only if ALL four preconditions hold simultaneously:

1. Exact scope match on `(tenantId, principal, endpoint)`.
2. Exact SHA-256 match on the canonicalized request payload.
3. Terminal status recorded on the stored idempotency record.
4. Strict half-open replay window check: `createdAtMs <= nowMs < expiresAtMs`.

**Required Verdict:**
When all four preconditions hold, the evaluator MUST return `REPLAY_CACHED`
with the original terminal response digest and original HTTP status without
re-executing the underlying ledger mutation or downstream side effect.

**Operator Action:**
Attach an explicit replay header (`Idempotency-Replayed: true`) and log the
replay event against the original execution reference while preserving payload
privacy outside shared knowledge packs.
