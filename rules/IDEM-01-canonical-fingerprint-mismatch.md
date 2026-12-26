---
id: IDEM-01
title: Canonical Fingerprint Mismatch
verdict: CONFLICT_422
owner: payments-platform
source: https://github.com/HiveForensics-AI/knolo-core/issues/294
review_by: 2027-06-30
---

**IDEM-01 — Canonical Fingerprint Mismatch (`CONFLICT_422`)**

**Contract Rule:**
When an incoming request reuses an active `Idempotency-Key` within the same
`(tenantId, principal, endpoint)` scope, the gateway MUST compare the SHA-256
digest of the canonicalized request payload against the stored fingerprint of
the original request.

- Object keys MUST be sorted deterministically (UTF-16 code-unit order) so
  benign JSON key reordering produces the identical fingerprint.
- Primitive types MUST remain distinct: integer `10000` and string `"10000"`
  MUST NOT hash to the same fingerprint.
- Every business-significant field (including destination account, currency,
  amount minor units, and line-item order) MUST participate in the digest.

**Required Verdict:**
If the stored record exists for the same scope and the canonical request
fingerprint differs from the stored fingerprint, the evaluator MUST return
`CONFLICT_422` (`HTTP 422 Unprocessable Content`). Never replay the cached
response and never execute the mutated payload under the reused key.

**Operator Action:**
Reject the mutated request with an explicit mismatch error code and instruct
the caller to generate a fresh `Idempotency-Key` for the new payment or job
parameters.
