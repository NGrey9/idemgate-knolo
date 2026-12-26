---
id: IDEM-02
title: In-Flight Concurrent Lock Contention
verdict: RETRY_LATER_409
owner: payments-platform
source: https://github.com/HiveForensics-AI/knolo-core/issues/294
review_by: 2027-06-30
---

**IDEM-02 — In-Flight Concurrent Lock Contention (`RETRY_LATER_409`)**

**Contract Rule:**
When an incoming request matches the scope and canonical payload fingerprint of
an existing `Idempotency-Key` whose ledger state is still `IN_FLIGHT` (the
first attempt has neither committed a terminal response nor released its lock
lease), the gateway MUST NOT execute a parallel side effect and MUST NOT invent
a synthetic success response.

- If the stored state is `IN_FLIGHT` and the request fingerprint differs,
  `IDEM-01` (`CONFLICT_422`) takes precedence so payload corruption is flagged
  immediately rather than masked behind a transient lock retry.
- If the stored state is `IN_FLIGHT` and the request fingerprint matches, check
  whether the lock lease is still active (`nowMs < lockExpiresAtMs`).

**Required Verdict:**
For an active concurrent in-flight execution with a matching canonical
fingerprint, the evaluator MUST return `RETRY_LATER_409` (`HTTP 409 Conflict`
with a bounded `Retry-After` hint). Do not double-charge or dispatch a duplicate
worker job during lock contention.

**Operator Action:**
Hold the retry client with exponential backoff until the original attempt
reaches a terminal cached state (`COMPLETED` or `FAILED_TERMINAL`) or the lock
lease expires and recovery reconciliation confirms whether upstream execution
occurred.
