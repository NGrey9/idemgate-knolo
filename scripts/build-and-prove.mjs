import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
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
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { RULE_MAP } from '../src/evaluator.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RULES_DIR = path.join(ROOT, 'rules');
const PACK_DIR = path.join(ROOT, 'pack');
const EVIDENCE_DIR = path.join(ROOT, 'evidence');

const BOX_BIN = path.join(ROOT, 'node_modules', '@knolo', 'box', 'bin', 'knolo-box.mjs');
const CLI_BIN = path.join(ROOT, 'node_modules', '@knolo', 'cli', 'bin', 'knolo.mjs');
const MCP_BIN = path.join(ROOT, 'node_modules', '@knolo', 'mcp', 'bin', 'knolo-mcp.mjs');

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function runNode(binPath, args, label) {
  const result = spawnSync(process.execPath, [binPath, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  if (result.status !== 0) {
    throw new Error(
      `${label} failed (exit ${result.status}):\nSTDOUT:\n${result.stdout}\nSTDERR:\n${result.stderr}`,
    );
  }
  return result.stdout;
}

class StdioMcpClient {
  constructor(configPath) {
    this.child = spawn(process.execPath, [MCP_BIN, '--config', configPath], {
      cwd: ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = [];
    this.child.stderr.on('data', (chunk) => {
      this.stderr.push(chunk.toString('utf8'));
    });
    this.rl = readline.createInterface({ input: this.child.stdout });
    this.rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const msg = JSON.parse(trimmed);
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) {
          reject(new Error(`MCP error ${msg.error.code}: ${msg.error.message}`));
        } else {
          resolve(msg.result);
        }
      }
    });
    this.child.on('exit', (code) => {
      for (const { reject } of this.pending.values()) {
        reject(new Error(`knolo-mcp exited prematurely with code ${code}: ${this.stderr.join('')}`));
      }
      this.pending.clear();
    });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      this.child.stdin.write(`${payload}\n`);
    });
  }

  notify(method, params) {
    const payload = JSON.stringify({ jsonrpc: '2.0', method, params });
    this.child.stdin.write(`${payload}\n`);
  }

  async callTool(name, args) {
    const result = await this.request('tools/call', { name, arguments: args });
    if (result.isError) {
      throw new Error(`MCP tool ${name} returned error: ${JSON.stringify(result)}`);
    }
    const text = result.content?.find((item) => item.type === 'text')?.text;
    if (!text) {
      throw new Error(`MCP tool ${name} returned no text content.`);
    }
    return JSON.parse(text);
  }

  async close() {
    this.rl.close();
    this.child.stdin.end();
    await new Promise((resolve) => {
      if (this.child.exitCode !== null) return resolve();
      this.child.once('exit', resolve);
      setTimeout(() => {
        if (this.child.exitCode === null) this.child.kill();
        resolve();
      }, 3000);
    });
  }
}

async function main() {
  const pkg = JSON.parse(await readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'idemgate-knolo-build-'));
  try {
    const grokHome = path.join(tmpDir, 'empty-grok-home');
    const boxOut = path.join(tmpDir, 'box-out');
    const exportOut = path.join(tmpDir, 'export-out');
    const boxConfigPath = path.join(tmpDir, 'box.config.json');

    await mkdir(grokHome, { recursive: true });

    const boxConfig = {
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
    };
    await writeFile(boxConfigPath, `${JSON.stringify(boxConfig, null, 2)}\n`, 'utf8');

    // 1. Build public files-only V5 Knowledge Image via @knolo/box (zero memory/transcripts).
    runNode(BOX_BIN, ['build', '--config', boxConfigPath], 'knolo-box build');

    // 2. Export via @knolo/box WITHOUT --allow-private and WITHOUT --allow-findings.
    runNode(
      BOX_BIN,
      ['export', '--config', boxConfigPath, '--out', exportOut, '--license', 'Apache-2.0'],
      'knolo-box export',
    );

    const exportReport = JSON.parse(
      await readFile(path.join(exportOut, 'export-report.json'), 'utf8'),
    );
    if (!exportReport.ok) {
      throw new Error(`knolo-box export rejected image: ${JSON.stringify(exportReport)}`);
    }
    if (exportReport.findings.length !== 0 || exportReport.overrides.length !== 0) {
      throw new Error(
        `Expected zero publish findings and zero overrides, got: ${JSON.stringify(exportReport)}`,
      );
    }
    if (exportReport.images.length !== 1 || exportReport.images[0].scope !== 'files') {
      throw new Error(`Expected exactly one files scope image, got: ${JSON.stringify(exportReport.images)}`);
    }

    const pins = JSON.parse(await readFile(path.join(boxOut, 'pins.json'), 'utf8'));
    const exportedImage = exportReport.images[0];

    await mkdir(PACK_DIR, { recursive: true });
    await mkdir(EVIDENCE_DIR, { recursive: true });

    const shippedImagePath = path.join(PACK_DIR, 'files.v5');
    const shippedPolicyPath = path.join(PACK_DIR, 'policy.json');
    await copyFile(path.join(exportOut, 'files.v5'), shippedImagePath);
    await copyFile(path.join(boxOut, 'policy.json'), shippedPolicyPath);

    const shippedBytes = await readFile(shippedImagePath);
    const actualSha256 = sha256Hex(shippedBytes);
    if (actualSha256 !== exportedImage.sha256) {
      throw new Error(`Image SHA-256 mismatch: ${actualSha256} vs ${exportedImage.sha256}`);
    }

    const ruleFiles = (await readdir(RULES_DIR))
      .filter((name) => name.endsWith('.md'))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    const pinRecord = {
      name: pkg.name,
      version: pkg.version,
      license: 'Apache-2.0',
      scope: 'files',
      file: 'pack/files.v5',
      policyFile: 'pack/policy.json',
      sha256: actualSha256,
      stateRoot: exportedImage.stateRoot,
      bytes: exportedImage.bytes,
      chunks: exportedImage.chunks,
      sourceDigest: pins.scopes.files.sourceDigest,
      allowPrivate: false,
      allowFindings: false,
      findingsCount: exportReport.findings.length,
      overridesCount: exportReport.overrides.length,
      tooling: {
        '@knolo/box': pkg.devDependencies['@knolo/box'],
        '@knolo/cli': pkg.devDependencies['@knolo/cli'],
        '@knolo/mcp': pkg.devDependencies['@knolo/mcp'],
      },
      ruleFiles,
    };
    await writeFile(
      path.join(PACK_DIR, 'pin.json'),
      `${JSON.stringify(pinRecord, null, 2)}\n`,
      'utf8',
    );

    // 3. Mount exported pack in a clean receiver config and query all 5 rules over real MCP stdio.
    const receiverDir = path.join(tmpDir, 'receiver');
    const auditDir = path.join(receiverDir, 'audit');
    await mkdir(auditDir, { recursive: true });

    const mcpConfigPath = path.join(receiverDir, 'knolo-mcp.json');
    const mcpConfig = {
      agentId: 'idemgate-reviewer',
      sessionId: 'idemgate-proof-v1',
      auditDir,
      mounts: [
        {
          id: 'idemgate-rules',
          path: shippedImagePath,
          sha256: pinRecord.sha256,
          stateRoot: pinRecord.stateRoot,
          policyPath: shippedPolicyPath,
          agents: ['idemgate-reviewer'],
          principal: 'box:reader',
        },
      ],
    };
    await writeFile(mcpConfigPath, `${JSON.stringify(mcpConfig, null, 2)}\n`, 'utf8');

    const mcp = new StdioMcpClient(mcpConfigPath);
    const mcpProof = {};
    try {
      await mcp.request('initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'idemgate-proof-builder', version: '1.0.0' },
      });
      mcp.notify('notifications/initialized', {});

      const toolsList = await mcp.request('tools/list', {});
      const toolNames = toolsList.tools.map((t) => t.name).sort();
      const expectedTools = ['knolo_get', 'knolo_search', 'knolo_status', 'knolo_verify'];
      if (JSON.stringify(toolNames) !== JSON.stringify(expectedTools)) {
        throw new Error(`Unexpected MCP tool list: ${JSON.stringify(toolNames)}`);
      }

      const status = await mcp.callTool('knolo_status', {});
      const verify = await mcp.callTool('knolo_verify', { imageId: 'idemgate-rules' });
      if (!verify.results?.[0]?.valid || verify.results[0].stateRoot !== pinRecord.stateRoot) {
        throw new Error(`knolo_verify failed: ${JSON.stringify(verify)}`);
      }

      for (const [verdict, rule] of Object.entries(RULE_MAP)) {
        const searchRes = await mcp.callTool('knolo_search', {
          query: rule.query,
          imageIds: ['idemgate-rules'],
          limit: 3,
        });
        if (!searchRes.hits || searchRes.hits.length !== 1) {
          throw new Error(
            `Expected exactly 1 hit for ${rule.ruleId}, got ${searchRes.hits?.length}: ${JSON.stringify(searchRes)}`,
          );
        }
        const topHit = searchRes.hits[0];
        const receiptMeta = searchRes.receipts?.[0];
        if (topHit.match !== 'all' || !receiptMeta?.receiptId) {
          throw new Error(
            `Expected full match with receiptId for ${rule.ruleId}, got: ${JSON.stringify(searchRes)}`,
          );
        }
        if (!topHit.excerpt?.includes(rule.ruleId)) {
          throw new Error(
            `Top hit for ${rule.ruleId} did not match expected rule: ${JSON.stringify(topHit)}`,
          );
        }
        const fetched = await mcp.callTool('knolo_get', {
          imageId: 'idemgate-rules',
          objectId: topHit.objectId,
          stateRoot: topHit.stateRoot,
        });
        const bodyText = fetched.text ?? fetched.content ?? JSON.stringify(fetched);
        if (!bodyText.includes(`**${rule.ruleId} —`)) {
          throw new Error(
            `knolo_get body for ${rule.ruleId} missing heading "**${rule.ruleId} —"`,
          );
        }
        mcpProof[rule.ruleId] = {
          verdict,
          httpStatus: rule.httpStatus,
          query: rule.query,
          receiptId: receiptMeta.receiptId,
          match: topHit.match,
          hitCount: searchRes.hits.length,
          planRoot: receiptMeta.planRoot,
          resultRoot: receiptMeta.resultRoot,
          topHit: {
            imageId: topHit.imageId,
            objectId: topHit.objectId,
            stateRoot: topHit.stateRoot,
          },
        };
      }
      mcpProof._meta = {
        tools: toolNames,
        statusMounts: status.mounts.length,
        verifyValid: verify.results[0].valid,
      };
    } finally {
      await mcp.close();
    }

    // 4. Export redacted portable receipts, verify, and cite via real @knolo/cli.
    const reportRules = {};
    for (const rule of Object.values(RULE_MAP)) {
      const info = mcpProof[rule.ruleId];
      const receiptPath = path.join(EVIDENCE_DIR, `${rule.ruleId}.receipt.json`);
      const verifyPath = path.join(EVIDENCE_DIR, `${rule.ruleId}.verify.json`);
      const citePath = path.join(EVIDENCE_DIR, `${rule.ruleId}.cite.json`);

      runNode(
        CLI_BIN,
        [
          'receipt',
          'export',
          info.receiptId,
          '--config',
          mcpConfigPath,
          '--redact',
          '--out',
          receiptPath,
        ],
        `knolo receipt export ${rule.ruleId}`,
      );

      const verifyStdout = runNode(
        CLI_BIN,
        ['receipt', 'verify', receiptPath, '--pack', shippedImagePath],
        `knolo receipt verify ${rule.ruleId}`,
      );
      await writeFile(verifyPath, `${verifyStdout.trim()}\n`, 'utf8');
      const verifyJson = JSON.parse(verifyStdout);
      if (verifyJson.ok !== true) {
        throw new Error(`knolo receipt verify failed for ${rule.ruleId}: ${verifyStdout}`);
      }

      runNode(
        CLI_BIN,
        ['receipt', 'cite', receiptPath, '--pack', shippedImagePath, '--out', citePath],
        `knolo receipt cite ${rule.ruleId}`,
      );
      const citeJson = JSON.parse(await readFile(citePath, 'utf8'));
      const receiptBytes = await readFile(receiptPath);
      const bundleSha256 = sha256Hex(receiptBytes);

      reportRules[rule.ruleId] = {
        verdict: info.verdict,
        httpStatus: info.httpStatus,
        query: info.query,
        receiptId: info.receiptId,
        bundleFile: `evidence/${rule.ruleId}.receipt.json`,
        bundleSha256,
        topHit: info.topHit,
        verify: verifyJson,
        cite: citeJson,
      };
    }

    const report = {
      schema: 'idemgate-knolo-proof-report-v1',
      notice:
        'A Knolo receipt verifies retrieval integrity, policy authorization, and query replay against the pinned V5 Knowledge Image. It does not prove external settlement truth or real-world payment state.',
      pack: pinRecord,
      mcp: mcpProof._meta,
      rules: reportRules,
    };
    await writeFile(
      path.join(EVIDENCE_DIR, 'report.json'),
      `${JSON.stringify(report, null, 2)}\n`,
      'utf8',
    );

    console.log(
      JSON.stringify(
        {
          ok: true,
          packSha256: pinRecord.sha256,
          stateRoot: pinRecord.stateRoot,
          bytes: pinRecord.bytes,
          chunks: pinRecord.chunks,
          rulesProven: Object.keys(reportRules),
        },
        null,
        2,
      ),
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
