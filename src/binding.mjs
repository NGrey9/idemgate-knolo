import { createHash } from 'node:crypto';
import { RULE_MAP } from './evaluator.mjs';

const RULE_BY_ID = Object.freeze(
  Object.fromEntries(
    Object.entries(RULE_MAP).map(([verdict, info]) => [
      info.ruleId,
      { ...info, verdict },
    ]),
  ),
);

export function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

/**
 * Verifies that an exported Knolo receipt bundle + CLI verify/cite outputs
 * cryptographically bind to the expected IdemGate ruleId and pinned pack.
 *
 * Notice: this verifies retrieval integrity, authorization, and rule binding
 * against the pinned Knowledge Image; it does NOT assert external settlement truth.
 */
export function verifyRuleBinding({
  expectedRuleId,
  pin,
  bundle,
  bundleBytes,
  verifyOutput,
  citeOutput,
  expectedObjectId,
}) {
  const errors = [];
  const rule = RULE_BY_ID[expectedRuleId];
  if (!rule) {
    errors.push(`Unknown expectedRuleId: ${String(expectedRuleId)}`);
    return { ok: false, errors };
  }

  if (verifyOutput?.ok !== true) {
    errors.push('knolo receipt verify did not return ok=true');
  }
  if (verifyOutput?.integrity !== 'record-and-replay') {
    errors.push(`Unexpected integrity mode: ${String(verifyOutput?.integrity)}`);
  }
  if (verifyOutput?.decision !== 'allow') {
    errors.push(`Unexpected authorization decision: ${String(verifyOutput?.decision)}`);
  }
  if (verifyOutput?.redactedCaller !== true) {
    errors.push('Receipt bundle must have redactedCaller=true');
  }
  if (verifyOutput?.byteSha256 !== pin.sha256) {
    errors.push(`Pack byteSha256 mismatch: ${verifyOutput?.byteSha256} !== ${pin.sha256}`);
  }
  if (verifyOutput?.stateRoot !== pin.stateRoot) {
    errors.push(`Pack stateRoot mismatch: ${verifyOutput?.stateRoot} !== ${pin.stateRoot}`);
  }

  const expectedBundleDigest = `sha256-${sha256Hex(bundleBytes)}`;
  if (citeOutput?.version !== 'knolo-verified-answer-v1') {
    errors.push(`Unexpected cite version: ${String(citeOutput?.version)}`);
  }
  if (citeOutput?.bundleSha256 !== expectedBundleDigest) {
    errors.push(`Cite bundleSha256 mismatch: ${citeOutput?.bundleSha256} !== ${expectedBundleDigest}`);
  }
  if (
    citeOutput?.pack?.byteSha256 !== pin.sha256 ||
    citeOutput?.pack?.stateRoot !== pin.stateRoot
  ) {
    errors.push('Cite pack pin does not match pack/pin.json');
  }

  const receiptQuery = bundle?.receipt?.query ?? '';
  if (receiptQuery !== rule.query) {
    errors.push(
      `Receipt query "${receiptQuery}" does not bind to ${expectedRuleId} (expected "${rule.query}")`,
    );
  }

  const returnedIds = (bundle?.receipt?.returned ?? []).map((item) => item.objectId);
  if (returnedIds.length !== 1) {
    errors.push(`Expected exactly 1 returned objectId, got ${returnedIds.length}`);
  }
  if (expectedObjectId && returnedIds[0] !== expectedObjectId) {
    errors.push(
      `Returned objectId ${returnedIds[0]} does not match rule objectId ${expectedObjectId}`,
    );
  }

  return { ok: errors.length === 0, errors };
}
