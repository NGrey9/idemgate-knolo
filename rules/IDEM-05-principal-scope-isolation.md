---
id: IDEM-05
title: Principal and Endpoint Scope Isolation
verdict: DENY_SCOPE_MISMATCH
owner: payments-platform
source: https://github.com/HiveForensics-AI/knolo-core/issues/294
review_by: 2027-06-30
---

**IDEM-05 — Principal and Endpoint Scope Isolation (`DENY_SCOPE_MISMATCH`)**

**Contract Rule:**
An `Idempotency-Key` MUST NEVER be looked up in a global keyspace shared across
tenants, principals, or API endpoints. Every stored record MUST bind the key to
its exact `(tenantId, principal, endpoint)` tuple.

- A retry sent by a different `tenantId` or `principal` carrying an existing
  `Idempotency-Key` MUST NOT observe the stored response, status code, or
  payload mismatch details of another caller.
- Reusing the same `Idempotency-Key` across two distinct endpoints (for
  example `POST /v1/payouts` versus `POST /v1/refunds`) MUST be rejected
  explicitly rather than replaying a response from the wrong operation.

**Required Verdict:**
If a key collision occurs across differing `tenantId`, `principal`, or
`endpoint` boundaries, the evaluator MUST return `DENY_SCOPE_MISMATCH` (`HTTP
403` / fail-closed scope denial) before inspecting payload contents, revealing
zero fields from the stored record.

**Operator Action:**
Partition idempotency storage by `(tenantId, principal, endpoint, key)` and
audit client key generators to ensure cryptographically random per-request
identifiers (UUIDv4 / ULID) rather than sequential invoice numbers.
