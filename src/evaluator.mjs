import { createHash } from 'node:crypto';

export const RULE_MAP = Object.freeze({
  CONFLICT_422: {
    ruleId: 'IDEM-01',
    query: 'IDEM-01 canonical fingerprint mismatch',
    httpStatus: 422,
  },
  RETRY_LATER_409: {
    ruleId: 'IDEM-02',
    query: 'IDEM-02 concurrent lock contention',
    httpStatus: 409,
  },
  REPLAY_CACHED: {
    ruleId: 'IDEM-03',
    query: 'IDEM-03 terminal replay within TTL',
    httpStatus: 200,
  },
  HOLD_EXPIRED_KEY: {
    ruleId: 'IDEM-04',
    query: 'IDEM-04 expired key reuse window',
    httpStatus: 409,
  },
  DENY_SCOPE_MISMATCH: {
    ruleId: 'IDEM-05',
    query: 'IDEM-05 principal endpoint scope isolation',
    httpStatus: 403,
  },
});

function compareUtf16(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

/**
 * Deterministic canonical JSON serializer (sorted object keys by UTF-16 code units,
 * strict type preservation, rejects non-finite numbers and undefined values).
 */
export function canonicalJson(value) {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Canonical payload cannot contain non-finite numbers.');
    }
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (kind === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  if (kind === 'object') {
    const keys = Object.keys(value).sort(compareUtf16);
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    }
    return `{${parts.join(',')}}`;
  }
  throw new Error(`Unsupported canonical payload value type: ${kind}`);
}

/**
 * Computes the domain-separated SHA-256 fingerprint of a request payload.
 * Payloads remain local to the gateway and are never sent into Knolo MCP queries.
 */
export function fingerprintPayload(payload) {
  const canonical = canonicalJson(payload);
  const digest = createHash('sha256')
    .update(`idemgate:payload:v1\0${canonical}`, 'utf8')
    .digest('hex');
  return `sha256-${digest}`;
}

/**
 * Evaluates an incoming idempotent API request against an optional stored ledger record.
 *
 * Precondition order (fail-closed):
 *   1. No stored record for key -> ALLOW_NEW (no rule conflict)
 *   2. Scope mismatch (tenantId / principal / endpoint) -> DENY_SCOPE_MISMATCH (IDEM-05)
 *      Checked BEFORE payload comparison so cross-tenant callers learn nothing about stored payload.
 *   3. Canonical payload fingerprint mismatch -> CONFLICT_422 (IDEM-01)
 *      Checked BEFORE in-flight lock or TTL so payload mutation is never masked as a transient retry.
 *   4. In-flight state:
 *      - nowMs < lockExpiresAtMs -> RETRY_LATER_409 (IDEM-02)
 *      - nowMs >= lockExpiresAtMs -> HOLD_EXPIRED_KEY (IDEM-04, stale lock requires reconciliation)
 *   5. Terminal state (COMPLETED / FAILED_TERMINAL):
 *      - createdAtMs <= nowMs < expiresAtMs -> REPLAY_CACHED (IDEM-03)
 *      - nowMs >= expiresAtMs or nowMs < createdAtMs -> HOLD_EXPIRED_KEY (IDEM-04)
 */
export function evaluateIdempotency({ incoming, stored }) {
  if (!incoming || typeof incoming !== 'object') {
    throw new Error('incoming request must be an object.');
  }
  const incomingFingerprint = fingerprintPayload(incoming.payload);

  if (!stored) {
    return {
      verdict: 'ALLOW_NEW',
      ruleId: null,
      httpStatus: 201,
      incomingFingerprint,
      reason: 'No prior record exists for this Idempotency-Key; safe to execute.',
    };
  }

  const storedFingerprint =
    stored.payloadFingerprint ?? fingerprintPayload(stored.payload);

  if (
    stored.tenantId !== incoming.tenantId ||
    stored.principal !== incoming.principal ||
    stored.endpoint !== incoming.endpoint
  ) {
    return {
      verdict: 'DENY_SCOPE_MISMATCH',
      ruleId: RULE_MAP.DENY_SCOPE_MISMATCH.ruleId,
      httpStatus: RULE_MAP.DENY_SCOPE_MISMATCH.httpStatus,
      incomingFingerprint,
      reason:
        'Idempotency-Key belongs to a different (tenantId, principal, endpoint) scope; failing closed without leaking stored state.',
    };
  }

  if (storedFingerprint !== incomingFingerprint) {
    return {
      verdict: 'CONFLICT_422',
      ruleId: RULE_MAP.CONFLICT_422.ruleId,
      httpStatus: RULE_MAP.CONFLICT_422.httpStatus,
      incomingFingerprint,
      storedFingerprint,
      reason:
        'Canonical payload SHA-256 differs from the original request recorded under this Idempotency-Key.',
    };
  }

  if (stored.state === 'IN_FLIGHT') {
    if (
      typeof stored.lockExpiresAtMs === 'number' &&
      incoming.nowMs >= stored.lockExpiresAtMs
    ) {
      return {
        verdict: 'HOLD_EXPIRED_KEY',
        ruleId: RULE_MAP.HOLD_EXPIRED_KEY.ruleId,
        httpStatus: RULE_MAP.HOLD_EXPIRED_KEY.httpStatus,
        incomingFingerprint,
        storedFingerprint,
        reason:
          'In-flight lock lease has expired (nowMs >= lockExpiresAtMs); reconcile upstream settlement before retrying.',
      };
    }
    return {
      verdict: 'RETRY_LATER_409',
      ruleId: RULE_MAP.RETRY_LATER_409.ruleId,
      httpStatus: RULE_MAP.RETRY_LATER_409.httpStatus,
      incomingFingerprint,
      storedFingerprint,
      reason:
        'Matching request is currently IN_FLIGHT under an active lease; wait and retry without issuing a parallel side effect.',
    };
  }

  if (stored.state === 'COMPLETED' || stored.state === 'FAILED_TERMINAL') {
    if (
      incoming.nowMs >= stored.createdAtMs &&
      incoming.nowMs < stored.expiresAtMs
    ) {
      return {
        verdict: 'REPLAY_CACHED',
        ruleId: RULE_MAP.REPLAY_CACHED.ruleId,
        httpStatus: stored.cachedHttpStatus ?? RULE_MAP.REPLAY_CACHED.httpStatus,
        incomingFingerprint,
        storedFingerprint,
        cachedResponseDigest: stored.cachedResponseDigest ?? null,
        reason:
          'Scope, canonical fingerprint, terminal status, and half-open [createdAtMs, expiresAtMs) TTL all hold; safe to replay cached response.',
      };
    }
    return {
      verdict: 'HOLD_EXPIRED_KEY',
      ruleId: RULE_MAP.HOLD_EXPIRED_KEY.ruleId,
      httpStatus: RULE_MAP.HOLD_EXPIRED_KEY.httpStatus,
      incomingFingerprint,
      storedFingerprint,
      reason:
        'Request timestamp is outside the half-open [createdAtMs, expiresAtMs) replay window; refuse silent replay or blind re-execution.',
    };
  }

  throw new Error(`Unknown stored idempotency state: ${String(stored.state)}`);
}
