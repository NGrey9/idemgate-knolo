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
import { RULE_MAP } from '../src/evaluator.mjs';
import { sha256Hex, verifyRuleBinding } from '../src/binding.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RULES_DIR = path.join(ROOT, 'rules');
const PACK_DIR = path.join(ROOT, 'pack');
const EVIDENCE_DIR = path.join(ROOT, 'evidence');
const BOX_BIN = path.join(ROOT, 'node_modules', '@knolo', 'box', 'bin', 'knolo-box.mjs');
const CLI_BIN = path.join(ROOT, 'node_modules', '@knolo', 'cli', 'bin', 'knolo.mjs');

function runCli(binPath, args) {
  return spawnSync(process.execPath, [binPath, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  });
}

async function main() {
  const pin = JSON.parse(await readFile(path.join(PACK_DIR, 'pin.json'), 'utf8'));
  const report = JSON.parse(await readFile(path.join(EVIDENCE_DIR, 'report.json'), 'utf8'));
  const packPath = path.join(PACK_DIR, 'files.v5');
  const shippedBytes = await readFile(packPath);
  const actualSha = sha256Hex(shippedBytes);

  if (actualSha !== pin.sha256) {
    throw new Error(`pack/files.v5 SHA-256 mismatch: ${actualSha} !== ${pin.sha256}`);
  }
  if (pin.allowPrivate !== false || pin.allowFindings !== false) {
    throw new Error('Pack pin must record allowPrivate=false and allowFindings=false.');
  }

  const packEntries = await readdir(PACK_DIR);
  for (const forbidden of ['memory.v5', 'transcripts.v5']) {
    if (packEntries.includes(forbidden)) {
      throw new Error(`Forbidden private scope image found in pack/: ${forbidden}`);
    }
  }

  const ruleIds = Object.values(RULE_MAP).map((r) => r.ruleId);
  const loaded = {};

  for (const ruleId of ruleIds) {
    const receiptPath = path.join(EVIDENCE_DIR, `${ruleId}.receipt.json`);
    const bundleBytes = await readFile(receiptPath);
    const bundle = JSON.parse(bundleBytes.toString('utf8'));

    const verifyRun = runCli(CLI_BIN, ['receipt', 'verify', receiptPath, '--pack', packPath]);
    if (verifyRun.status !== 0) {
      throw new Error(`knolo receipt verify failed for ${ruleId}: ${verifyRun.stderr || verifyRun.stdout}`);
    }
    const verifyOutput = JSON.parse(verifyRun.stdout);

    const citeRun = runCli(CLI_BIN, ['receipt', 'cite', receiptPath, '--pack', packPath]);
    if (citeRun.status !== 0) {
      throw new Error(`knolo receipt cite failed for ${ruleId}: ${citeRun.stderr || citeRun.stdout}`);
    }
    const citeOutput = JSON.parse(citeRun.stdout);

    const expectedObjectId = report.rules[ruleId]?.topHit?.objectId;
    const binding = verifyRuleBinding({
      expectedRuleId: ruleId,
      pin,
      bundle,
      bundleBytes,
      verifyOutput,
      citeOutput,
      expectedObjectId,
    });
    if (!binding.ok) {
      throw new Error(`Rule binding failed for ${ruleId}: ${binding.errors.join('; ')}`);
    }

    loaded[ruleId] = { bundle, bundleBytes, verifyOutput, citeOutput, expectedObjectId };
  }

  // Cross-rule swap matrix: all 5 * 4 = 20 mismatched pairings MUST be rejected.
  let crossSwapRejections = 0;
  for (const expectedRuleId of ruleIds) {
    for (const swappedRuleId of ruleIds) {
      if (expectedRuleId === swappedRuleId) continue;
      const swapped = loaded[swappedRuleId];
      const check = verifyRuleBinding({
        expectedRuleId,
        pin,
        bundle: swapped.bundle,
        bundleBytes: swapped.bundleBytes,
        verifyOutput: swapped.verifyOutput,
        citeOutput: swapped.citeOutput,
        expectedObjectId: loaded[expectedRuleId].expectedObjectId,
      });
      if (check.ok) {
        throw new Error(`Cross-rule swap was NOT rejected: ${expectedRuleId} vs ${swappedRuleId}`);
      }
      crossSwapRejections += 1;
    }
  }

  // Tamper test + byte-for-byte deterministic rebuild test in a clean temp dir.
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'idemgate-knolo-verify-'));
  let tamperRejected = false;
  let byteForByteMatch = false;
  try {
    // 1-byte tamper check on files.v5
    const tamperedPath = path.join(tmpDir, 'tampered.v5');
    await copyFile(packPath, tamperedPath);
    const tamperedBytes = Buffer.from(shippedBytes);
    tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
    await writeFile(tamperedPath, tamperedBytes);

    const tamperRun = runCli(CLI_BIN, [
      'receipt',
      'verify',
      path.join(EVIDENCE_DIR, 'IDEM-01.receipt.json'),
      '--pack',
      tamperedPath,
    ]);
    tamperRejected = tamperRun.status !== 0;
    if (!tamperRejected) {
      throw new Error(`Expected 1-byte tampered pack to fail verification, got: ${tamperRun.stdout}`);
    }

    // Fresh rebuild from rules/ without --allow-private or --allow-findings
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

    const buildRun = runCli(BOX_BIN, ['build', '--config', cfgPath]);
    if (buildRun.status !== 0) {
      throw new Error(`Fresh rebuild failed: ${buildRun.stderr || buildRun.stdout}`);
    }
    const exportRun = runCli(BOX_BIN, [
      'export',
      '--config',
      cfgPath,
      '--out',
      exportOut,
      '--license',
      'Apache-2.0',
    ]);
    if (exportRun.status !== 0) {
      throw new Error(`Fresh export failed: ${exportRun.stderr || exportRun.stdout}`);
    }

    const rebuiltBytes = await readFile(path.join(exportOut, 'files.v5'));
    const rebuiltSha = sha256Hex(rebuiltBytes);
    byteForByteMatch =
      rebuiltSha === pin.sha256 && Buffer.compare(rebuiltBytes, shippedBytes) === 0;
    if (!byteForByteMatch) {
      throw new Error(
        `Deterministic rebuild mismatch: rebuilt=${rebuiltSha} vs shipped=${pin.sha256}`,
      );
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        packSha256: pin.sha256,
        stateRoot: pin.stateRoot,
        verifiedReceipts: ruleIds.length,
        crossSwapRejections,
        tamperRejected,
        byteForByteRebuildMatch: byteForByteMatch,
        notice:
          'Knolo receipts verify retrieval integrity, policy authorization, and query replay — not external claim truth.',
      },
      null,
      2,
    ),
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
