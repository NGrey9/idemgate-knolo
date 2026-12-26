import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateIdempotency } from '../src/evaluator.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function main() {
  const fixtures = JSON.parse(
    await readFile(path.join(ROOT, 'fixtures', 'cases.json'), 'utf8'),
  );
  const report = JSON.parse(
    await readFile(path.join(ROOT, 'evidence', 'report.json'), 'utf8'),
  );

  const results = [];
  for (const scenario of fixtures.cases) {
    const decision = evaluateIdempotency({
      incoming: scenario.incoming,
      stored: scenario.stored,
    });
    if (
      decision.verdict !== scenario.expectedVerdict ||
      decision.ruleId !== scenario.expectedRuleId
    ) {
      throw new Error(
        `Fixture ${scenario.id} mismatch: got (${decision.verdict}, ${decision.ruleId}), expected (${scenario.expectedVerdict}, ${scenario.expectedRuleId})`,
      );
    }
    const evidence = decision.ruleId ? report.rules[decision.ruleId] : null;
    results.push({
      caseId: scenario.id,
      verdict: decision.verdict,
      httpStatus: decision.httpStatus,
      ruleId: decision.ruleId,
      receiptId: evidence?.receiptId ?? null,
      bundleSha256: evidence?.cite?.bundleSha256 ?? null,
    });
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        packSha256: report.pack.sha256,
        stateRoot: report.pack.stateRoot,
        evaluatedCases: results.length,
        results,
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
