# IdemGate — Apache-2.0 Knolo V5 Knowledge Pack & MCP Receipt Proof

**IdemGate** is a deterministic API `Idempotency-Key` contract checker paired with a public, Apache-2.0 **Knolo V5 Knowledge Pack** (`pack/files.v5`) and five redacted, cryptographically verified `@knolo/mcp` query receipts (`evidence/IDEM-01.receipt.json` through `evidence/IDEM-05.receipt.json`).

Built for the [Knolo Open-Source Challenge (`HiveForensics-AI/knolo-core#294`)](https://github.com/HiveForensics-AI/knolo-core/issues/294) — **Lane 3 (Open Knowledge Pack)**.

## Why IdemGate?

Payment, payout, refund, and ledger gateways routinely suffer duplicate charges, silent parameter mutation, and cross-tenant key leaks when retry logic is ad hoc. IdemGate separates:

1. **Local deterministic evaluation (`src/evaluator.mjs`)** — canonicalizes JSON payloads locally (UTF-16 sorted keys, strict type distinction between `10000` and `"10000"`, domain-separated SHA-256) so raw payloads **never** leave the gateway or enter Knolo queries.
2. **Pinned public contract knowledge (`pack/files.v5`)** — five atomic, Apache-2.0 contract rules (`IDEM-01`–`IDEM-05`) built and exported via `@knolo/box@0.1.2` (`files` scope only; **no** `--allow-private`, **no** `--allow-findings`, **zero** memory/transcripts/PII).
3. **Verifiable retrieval receipts (`evidence/*.receipt.json`)** — every rule lookup was executed over real stdio JSON-RPC against `@knolo/mcp@0.2.4`, exported with `knolo receipt export --redact`, and verified offline via `@knolo/cli@6.2.11` (`knolo receipt verify` and `knolo receipt cite`).

> **Scope & Honesty Notice:** A Knolo receipt verifies **retrieval integrity, policy authorization (`box:reader` allow), and query replay** against the pinned V5 Knowledge Image. It does **not** prove external claim truth, upstream settlement finality, or real-world bank state.

---

## Pinned Pack Metadata

| Field | Value |
| --- | --- |
| License | `Apache-2.0` (`allowPrivate: false`, `allowFindings: false`, `findingsCount: 0`, `overridesCount: 0`) |
| Image file | `pack/files.v5` (`12200` bytes, `5` atomic chunks, `files` scope only) |
| File SHA-256 | `688a81bb08c8342631ec868a89f943375c8adde2a2ac4695c14c9e0c80503191` |
| V5 `stateRoot` | `sha256-410088d3e7a577ad5701b1f29a2f4016d36c1f3879cd2e13894ad02f4d796c62` |
| Source digest | `673063484b84b564d9b8b0251eb52d7211bc09d4f42c15f36d8b00846446ca15` |
| Tooling pins | `@knolo/box@0.1.2`, `@knolo/cli@6.2.11`, `@knolo/mcp@0.2.4` |

---

## Rules & Verified Receipt Table

| Rule ID | Verdict | HTTP | Object ID (`files.v5`) | Receipt ID | Cited `bundleSha256` |
| --- | --- | --- | --- | --- | --- |
| `IDEM-01` | `CONFLICT_422` | 422 | `sha256-009220e0f73ebd23bef6769cc9ec542ad4f30824aba6d089e140f9e95fef02ac` | `qr_aadaf169203947d18f99c4a9` | `sha256-e81fdb7d0cf6b998ced5d05954590138041a6b220e308582431a84d9818b4c94` |
| `IDEM-02` | `RETRY_LATER_409` | 409 | `sha256-db5f94178bd63062789643eaae91f981b1a65b127466bb56bdb6d3d2c0c8b901` | `qr_b6a2ddaa3184471a828ead73` | `sha256-758551c83fc08c205d514257ad1d097a68b7784e4a297096642041ae94e30169` |
| `IDEM-03` | `REPLAY_CACHED` | 200 | `sha256-099003d1844e078943f19e81b041afecbf1817fc36a99f38233ca5575a43751c` | `qr_49e77fd106004c6ea62a9929` | `sha256-efbe4869fc2c1d79aa290650388223d7f2775b9c701ba0a507b569aefdcaccc2` |
| `IDEM-04` | `HOLD_EXPIRED_KEY` | 409 | `sha256-5785826b161a48cc423b915a19379a77d0ce66a17d544e0387be5e5b6d0c4146` | `qr_5ea1c4f97e3447e6b369c6d8` | `sha256-d9179dced6d766ffebdfb79efd9215dff29c42276da4472e8d8ecc26457aeea6` |
| `IDEM-05` | `DENY_SCOPE_MISMATCH` | 403 | `sha256-cb73170e586753029bdbc4a2431dce6ce96704957fb5330823cc6afaf49ad8ae` | `qr_55b7462065ad46ca947cd95c` | `sha256-8ffad6e737a709b9708e296914a0f3d2f2c20cf201f4983306d8bf51c75408a5` |

---

## Quick Verification (Cross-Platform: Linux, macOS, Windows)

Requires Node.js >= 20.

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run verify
npm run demo
```

What `npm run verify` and `npm test` check:

- Offline `knolo receipt verify` and `knolo receipt cite` for all 5 shipped receipt bundles (`ok: true`, `integrity: "record-and-replay"`, `decision: "allow"`, `redactedCaller: true`).
- Exact rule-to-receipt binding (`src/binding.mjs`) plus **all 20 cross-rule swap rejections** (`5 x 4` mismatched `(ruleId, receipt)` pairings fail closed).
- **1-byte image tamper rejection**: flipping 1 bit in a temporary copy of `pack/files.v5` causes `knolo receipt verify` to fail non-zero.
- **Byte-for-byte deterministic rebuild**: running `knolo-box build` + `knolo-box export --license Apache-2.0` from `rules/` in a clean temporary directory produces bytes identical to `pack/files.v5` (`sha256` and `stateRoot` match).
- All 10 zero-PII synthetic fixtures in `fixtures/cases.json` plus strict half-open TTL `[createdAtMs, expiresAtMs)` boundary tests and cross-tenant non-leakage checks.

To regenerate the pack and fresh live MCP receipts end-to-end:

```bash
npm run build-proof
```

---

## Verbatim CLI Verification Sample (`IDEM-01`)

Command:

```bash
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify evidence/IDEM-01.receipt.json --pack pack/files.v5
```

Output (`evidence/IDEM-01.verify.json`):

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_aadaf169203947d18f99c4a9",
  "byteSha256": "688a81bb08c8342631ec868a89f943375c8adde2a2ac4695c14c9e0c80503191",
  "stateRoot": "sha256-410088d3e7a577ad5701b1f29a2f4016d36c1f3879cd2e13894ad02f4d796c62",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

Command:

```bash
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite evidence/IDEM-01.receipt.json --pack pack/files.v5
```

Output (`evidence/IDEM-01.cite.json`):

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-e81fdb7d0cf6b998ced5d05954590138041a6b220e308582431a84d9818b4c94",
  "pack": {
    "byteSha256": "688a81bb08c8342631ec868a89f943375c8adde2a2ac4695c14c9e0c80503191",
    "stateRoot": "sha256-410088d3e7a577ad5701b1f29a2f4016d36c1f3879cd2e13894ad02f4d796c62"
  }
}
```

---

## License & AI-Assisted Disclosure

- **License:** Apache-2.0 (see [LICENSE](./LICENSE) and [NOTICE](./NOTICE)). All rule documents, evaluator code, fixtures, and scripts are original synthetic content containing zero private data, zero credentials, and zero PII.
- **AI Disclosure (per `HiveForensics-AI/knolo-core#294`):** An AI coding agent assisted in authoring, testing, and packaging this Knowledge Pack and proof harness. The human repository owner reviewed, verified, and submits this entry as the responsible entrant under the Apache-2.0 license.
