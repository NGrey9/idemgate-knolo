import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson,
  evaluateIdempotency,
  fingerprintPayload,
  RULE_MAP,
} from '../src/evaluator.mjs';
import { sha256Hex, verifyRuleBinding } from '../src/binding.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PACK_DIR = path.join(ROOT, 'pack');
const RULES_DIR = path.join(ROOT, 'rules');
const EVIDENCE_DIR = path.join(ROOT, 'evidence');
const BOX_BIN = path.join(ROOT, 'node_modules', '@knolo', 'box', 'bin', 'knolo-box.mjs');
const CLI_BIN = path.join(ROOT, 'node_modules', '@knolo', 'cli', 'bin', 'knolo.mjs');

test('canonicalJson and fingerprintPayload preserve types and normalize key order', () => {
  const a = { z: 1, a: { c: true, b: -0 }, items: [1, 2] };
  const b = { items: [1, 2], a: { b: 0, c: true }, z: 1, ignored: undefined };
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(fingerprintPayload(a), fingerprintPayload(b));

  // Type distinction: integer 10000 vs string "10000"
  assert.notEqual(
    fingerprintPayload({ amountMinor: 10000 }),
    fingerprintPayload({ amountMinor: '10000' }),
  );

  // Array order is significant
  assert.notEqual(
    fingerprintPayload({ items: ['a', 'b'] }),
    fingerprintPayload({ items: ['b', 'a'] }),
  );

  // Non-finite numbers fail closed
  assert.throws(() => canonicalJson({ amount: Number.NaN }), /non-finite/i);
  assert.throws(() => canonicalJson({ amount: Number.POSITIVE_INFINITY }), /non-finite/i);
});

test('all 10 synthetic zero-PII fixtures produce exact expected verdicts and rules', async () => {
  const fixtures = JSON.parse(
    await readFile(path.join(ROOT, 'fixtures', 'cases.json'), 'utf8'),
  );
  assert.equal(fixtures.cases.length, 10);

  for (const scenario of fixtures.cases) {
    const res = evaluateIdempotency({
      incoming: scenario.incoming,
      stored: scenario.stored,
    });
    assert.equal(res.verdict, scenario.expectedVerdict, scenario.id);
    assert.equal(res.ruleId, scenario.expectedRuleId, scenario.id);
  }
});

test('half-open TTL boundary [createdAtMs, expiresAtMs) holds at exact boundaries', () => {
  const baseStored = {
    tenantId: 'tenant_alpha',
    principal: 'svc_checkout',
    endpoint: 'POST /v1/payouts',
    state: 'COMPLETED',
    createdAtMs: 1000,
    expiresAtMs: 2000,
    cachedHttpStatus: 200,
    payload: { amountMinor: 100, currency: 'USD' },
  };
  const makeIncoming = (nowMs) => ({
    tenantId: 'tenant_alpha',
    principal: 'svc_checkout',
    endpoint: 'POST /v1/payouts',
    nowMs,
    payload: { currency: 'USD', amountMinor: 100 },
  });

  assert.equal(
    evaluateIdempotency({ stored: baseStored, incoming: makeIncoming(999) }).verdict,
    'HOLD_EXPIRED_KEY',
  );
  assert.equal(
    evaluateIdempotency({ stored: baseStored, incoming: makeIncoming(1000) }).verdict,
    'REPLAY_CACHED',
  );
  assert.equal(
    evaluateIdempotency({ stored: baseStored, incoming: makeIncoming(1999) }).verdict,
    'REPLAY_CACHED',
  );
  assert.equal(
    evaluateIdempotency({ stored: baseStored, incoming: makeIncoming(2000) }).verdict,
    'HOLD_EXPIRED_KEY',
  );
});

test('DENY_SCOPE_MISMATCH fails closed without leaking stored fingerprint or cached response', () => {
  const stored = {
    tenantId: 'tenant_alpha',
    principal: 'svc_checkout',
    endpoint: 'POST /v1/payouts',
    state: 'COMPLETED',
    createdAtMs: 1000,
    expiresAtMs: 2000,
    cachedHttpStatus: 200,
    cachedResponseDigest: 'sha256-secret',
    payload: { amountMinor: 100, currency: 'USD' },
  };

  for (const override of [
    { tenantId: 'tenant_beta' },
    { principal: 'svc_other' },
    { endpoint: 'POST /v1/refunds' },
  ]) {
    const res = evaluateIdempotency({
      stored,
      incoming: {
        tenantId: 'tenant_alpha',
        principal: 'svc_checkout',
        endpoint: 'POST /v1/payouts',
        ...override,
        nowMs: 1500,
        payload: { amountMinor: 999, currency: 'EUR' },
      },
    });
    assert.equal(res.verdict, 'DENY_SCOPE_MISMATCH');
    assert.equal(res.ruleId, 'IDEM-05');
    assert.equal(res.storedFingerprint, undefined);
    assert.equal(res.cachedResponseDigest, undefined);
  }
});

test('shipped Apache-2.0 pack has zero private scopes and passes real knolo receipt verify/cite for all 5 rules', async () => {
  const pin = JSON.parse(await readFile(path.join(PACK_DIR, 'pin.json'), 'utf8'));
  const report = JSON.parse(await readFile(path.join(EVIDENCE_DIR, 'report.json'), 'utf8'));
  const packPath = path.join(PACK_DIR, 'files.v5');
  const packEntries = await readdir(PACK_DIR);

  assert.equal(pin.license, 'Apache-2.0');
  assert.equal(pin.allowPrivate, false);
  assert.equal(pin.allowFindings, false);
  assert.equal(pin.findingsCount, 0);
  assert.equal(pin.overridesCount, 0);
  assert.ok(!packEntries.includes('memory.v5'));
  assert.ok(!packEntries.includes('transcripts.v5'));

  const ruleIds = Object.values(RULE_MAP).map((r) => r.ruleId);
  const verified = {};

  for (const ruleId of ruleIds) {
    const receiptPath = path.join(EVIDENCE_DIR, `${ruleId}.receipt.json`);
    const bundleBytes = await readFile(receiptPath);
    const bundle = JSON.parse(bundleBytes.toString('utf8'));

    const verifyRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'receipt', 'verify', receiptPath, '--pack', packPath],
      { cwd: ROOT, encoding: 'utf8' },
    );
    assert.equal(verifyRun.status, 0, verifyRun.stderr || verifyRun.stdout);
    const verifyOutput = JSON.parse(verifyRun.stdout);

    const citeRun = spawnSync(
      process.execPath,
      [CLI_BIN, 'receipt', 'cite', receiptPath, '--pack', packPath],
      { cwd: ROOT, encoding: 'utf8' },
    );
    assert.equal(citeRun.status, 0, citeRun.stderr || citeRun.stdout);
    const citeOutput = JSON.parse(citeRun.stdout);

    const expectedObjectId = report.rules[ruleId].topHit.objectId;
    const binding = verifyRuleBinding({
      expectedRuleId: ruleId,
      pin,
      bundle,
      bundleBytes,
      verifyOutput,
      citeOutput,
      expectedObjectId,
    });
    assert.equal(binding.ok, true, `${ruleId}: ${binding.errors.join('; ')}`);

    verified[ruleId] = { bundle, bundleBytes, verifyOutput, citeOutput, expectedObjectId };
  }

  // All 20 cross-rule swaps MUST fail binding validation.
  let swapsChecked = 0;
  for (const expectedRuleId of ruleIds) {
    for (const swappedRuleId of ruleIds) {
      if (expectedRuleId === swappedRuleId) continue;
      const swapped = verified[swappedRuleId];
      const check = verifyRuleBinding({
        expectedRuleId,
        pin,
        bundle: swapped.bundle,
        bundleBytes: swapped.bundleBytes,
        verifyOutput: swapped.verifyOutput,
        citeOutput: swapped.citeOutput,
        expectedObjectId: verified[expectedRuleId].expectedObjectId,
      });
      assert.equal(check.ok, false, `Expected swap ${expectedRuleId}<-${swappedRuleId} to fail`);
      swapsChecked += 1;
    }
  }
  assert.equal(swapsChecked, 20);
});

test('1-byte image tamper is rejected by knolo receipt verify and fresh rebuild is byte-for-byte identical', async () => {
  const pin = JSON.parse(await readFile(path.join(PACK_DIR, 'pin.json'), 'utf8'));
  const packPath = path.join(PACK_DIR, 'files.v5');
  const shippedBytes = await readFile(packPath);
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'idemgate-knolo-test-'));

  try {
    // 1-byte tamper
    const tamperedPath = path.join(tmpDir, 'tampered.v5');
    await copyFile(packPath, tamperedPath);
    const tampered = Buffer.from(shippedBytes);
    tampered[tampered.length - 1] ^= 0x01;
    await writeFile(tamperedPath, tampered);

    const tamperRun = spawnSync(
      process.execPath,
      [
        CLI_BIN,
        'receipt',
        'verify',
        path.join(EVIDENCE_DIR, 'IDEM-01.receipt.json'),
        '--pack',
        tamperedPath,
      ],
      { cwd: ROOT, encoding: 'utf8' },
    );
    assert.notEqual(tamperRun.status, 0);

    // Byte-for-byte deterministic rebuild
    const grokHome = path.join(tmpDir, 'empty-grok-home');
    const boxOut = path.join(tmpDir, 'box-out');
    const exportOut = path.join(tmpDir, 'export-out');
    const cfgPath = path.join(tmpDir, 'box.config.json');
    await mkdir(grokHome, { recursive: true });
    await writeFile(
      cfgPath,
      `${JSON.stringify(
        {
          output: boxOut,
          grokHome,
          agents: ['idemgate-reviewer'],
          agentId: 'idemgate-reviewer',
          scopes: {
            files: { roots: [RULES_DIR] },
            skills: { roots: [] },
            memory: { roots: [] },
            transcripts: { roots: [] },
          },
        },
        null,
        2,
      )}\n`,
      'utf8',
    );

    const buildRun = spawnSync(process.execPath, [BOX_BIN, 'build', '--config', cfgPath], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    assert.equal(buildRun.status, 0, buildRun.stderr || buildRun.stdout);

    const exportRun = spawnSync(
      process.execPath,
      [BOX_BIN, 'export', '--config', cfgPath, '--out', exportOut, '--license', 'Apache-2.0'],
      { cwd: ROOT, encoding: 'utf8' },
    );
    assert.equal(exportRun.status, 0, exportRun.stderr || exportRun.stdout);

    const rebuiltBytes = await readFile(path.join(exportOut, 'files.v5'));
    assert.equal(sha256Hex(rebuiltBytes), pin.sha256);
    assert.equal(Buffer.compare(rebuiltBytes, shippedBytes), 0);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
