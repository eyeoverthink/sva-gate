# `@eyeoverthink/sva-gate` (`v2.2.4`)

[![CI: Node + MCP + Python](https://github.com/eyeoverthink/sva-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/sva-gate/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@eyeoverthink/sva-gate.svg)](https://www.npmjs.com/package/@eyeoverthink/sva-gate)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.eyeoverthink%2Fsva--gate-blue)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.eyeoverthink/sva-gate)
[![Glama Score](https://glama.ai/mcp/servers/eyeoverthink/sva-gate/badges/score.svg)](https://glama.ai/mcp/servers/eyeoverthink/sva-gate)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[SVA Gate on MCPRush](https://mcprush.com/vaughn-scott/sva-gate-mcp) — marketplace listing and security scan.

**Redact streaming API keys & PII, block prompt injections, and sign/verify AI agent tool calls with pinned Ed25519 receipts — in 0 dependencies.**

```bash
npm install @eyeoverthink/sva-gate
```

### 30-Second Quickstart: Catch Split-Token Secrets & Sign Agent Outputs

```js
import { StreamSealGuard, mintSvaEr1, evaluateSvaEr1 } from '@eyeoverthink/sva-gate';

// 1. Catch secrets even when an LLM stream splits them across chunks ("sk-ant-" + "api03-...")
const guard = new StreamSealGuard();
const safeOut =
  guard.push('Send token sk-ant-') +
  guard.push('api03-secretkey1234567890abcdef to alice@example.com') +
  guard.flush();
// -> "Send token ⟦SECRET_1⟧ to ⟦EMAIL_1⟧" (0 raw secrets leaked)
const restored = guard.session.unseal(safeOut, { strict: true });

// 2. Sign & verify an agent deliverable against a caller-pinned Ed25519 public key
const { receipt, deliverable, publicKeyHex } = mintSvaEr1({ rSan: { answer: 42 } });
const verdict = evaluateSvaEr1({ receipt, deliverable, expectedPublicKeys: [publicKeyHex] });
// -> { ok: true, outcome: 'verified', deliverable: 'verified', trust: 'pinned' }
```

### Drop-In Framework Recipes

#### Streaming LLM Wrapper (OpenAI / Anthropic / Vercel AI SDK)
```js
import { StreamSealGuard } from '@eyeoverthink/sva-gate/membrane';

export async function* guardTextStream(textChunks) {
  const guard = new StreamSealGuard();
  for await (const chunk of textChunks) {
    const out = guard.push(chunk);
    if (out) yield out;
  }
  const tail = guard.flush();
  if (tail) yield tail;
}
```

#### HTTP / Express / Hono Receipt-Verification Middleware
```js
import { evaluateSvaEr1 } from '@eyeoverthink/sva-gate/receipt';

export function requirePinnedReceipt(trustedKeys) {
  return (req, res, next) => {
    const out = evaluateSvaEr1({
      receipt: req.body?.receipt,
      deliverable: req.body?.deliverable,
      expectedPublicKeys: trustedKeys,
    });
    if (!out.ok) return res.status(403).json({ error: out.outcome, reason: out.reason });
    req.verifiedReceipt = out;
    next();
  };
}
```

---

> **2.1.0 — privacy membrane and skill crystallizer fixes** (synced with `@eyeoverthink/privacy-membrane` 1.4.0 and
> `@eyeoverthink/skill-crystallizer` 1.3.0). `StreamSealGuard` no longer leaks a JWT, PEM key, email, password or
> titled name whose fragment arrives as its own chunk; `SealSession.unseal(text, { strict: true })` restores only the
> exact `⟦TYPE_n⟧` placeholders the session issued; detection is linear on adversarial input. The skill binder now
> refuses quantity and negation words its examples never used ("Two $240 coats…", "…is not 25% off…") and tasks on
> which two rules that both fit the examples disagree; `explainApply` says why. MCP `serverInfo.version` now reports
> the package version.

> **2.0.0 — breaking: verification now asks whose signature counts.** A receipt is `ok` only when it is intact
> **and** signed by a key you name in `expectedPublicKeys` (CLI: `--key <hex>`). Without it an intact receipt is
> `outcome: 'integrity_only'`, because anyone can mint an intact receipt with their own key. Small-order Ed25519
> keys (which verify any message with no private key) are refused. AER-1 v0.4 receipts carry no issuer signature and
> are reported as `integrity_only`; their deliverable is now checked against the outputs. The Merkle tree is now real
> RFC 6962 (raw digest bytes); receipts minted by 1.x still verify and report `merkleEncoding: 'legacy-hex-text'`.
> `allowUnpinned: true` (CLI `--allow-unpinned`) restores the 1.x behaviour for demos and migration.

Unifies the proven standards from [`eyeoverthink/sva-standard`](https://github.com/eyeoverthink/sva-standard) (`v1.7.0`, 106/106 tri-runtime conformance) and [`eyeoverthink/logic-chain-judge`](https://github.com/eyeoverthink/logic-chain-judge) (`v1.0.0`, 321 tests) into **one installable package** with **zero external runtime dependencies** (Node 22+ ESM with TypeScript `.d.ts` definitions + pure Python 3.10+ stdlib companion in `python/`).

---

## 1. Drop Into Claude Code / Cursor / Codex / Any MCP Client (4 Lines)

```json
{
  "mcpServers": {
    "sva-gate": {
      "command": "npx",
      "args": ["-y", "@eyeoverthink/sva-gate", "mcp"]
    }
  }
}
```

Gives any agent **7 deterministic verification tools** over stdio JSON-RPC 2.0:

| MCP Tool | Layer | What It Enforces |
| --- | --- | --- |
| `sva_seal_text` | Layer 2 (`EMA/1`) | Seals PII/secrets (emails, SSNs, API keys, phones) into typed placeholders + `StreamSealGuard` cross-token split-secret sealing + keyword/zero-width prompt-injection scan |
| `sva_mint_receipt` | Layer 1 (`SVA-ER/1`) | Mints an Ed25519-signed, RFC 6962 `0x00`/`0x01` Merkle-proven receipt + matching `OPEG/1` `S4_COMMIT` envelope |
| `sva_verify_receipt` | Layer 1 (`SVA-ER/1` + `AER-1`) | Verifies **`SVA-ER/1`** receipts against a key you pin, and checks **`AER-1` v0.4** receipts (an individual Internet-Draft, `draft-zambo-aer1-26`, not an IETF standard) offline. AER-1 receipts carry no issuer signature, so they are reported as `integrity_only` |
| `sva_check_opeg` | Layer 2 (`OPEG/1`) | Fail-closed pre-commit gate: blocks `DIRECT_INFERENCE`, tampered `R_san` digests, and invalid receipts (`sva-er/1` or `aer-1`) |
| `sva_judge_audit` | Layer 3 (`SVA-JEV/1`) | Rule checks over judge results you supply (no model call): Wilson 95% CI > 2/3 on your counts, author self-vote exclusion, mandatory verbatim `>= 12`-char quotes, hidden planted-fake traps, and zero-LLM `new_terms` invention scanner |
| `sva_crystallize_skill` | Layer 1 (`VSC/1`) | Zero-LLM deterministic parameter binder induction with leave-one-out verification; refuses novel wording, unseen quantity/negation words and ambiguous rules (`testResult.refused` says why) |
| `sva_crystal_extract` | Layers 1+2 (`EMA/1` → `VSC/1` → `OPEG/1` → `SVA-ER/1`) | **Crystal Extractor**: one call that seals the document, induces or reuses a deterministic extraction crystal, gates the fields with OPEG/1 and mints + verifies a receipt binding sealed-input hash, crystal id/hash, OPEG verdict and output hash. 0 LLM tokens; a blocked extraction returns `fields: null` plus a receipt that says why (see [Crystal Extractor](#crystal-extractor)) |

---

## 2. CLI Quick Start (10-Second Offline Self-Test)

```bash
# Run built-in 3-layer verification (receipts + OPEG tamper block + StreamSealGuard + SVA-JEV/1 + skill crystallizer)
npx @eyeoverthink/sva-gate self-test

# Crystal Extractor: seal -> crystallize -> OPEG -> receipt in one call (exit 1 when blocked)
npx @eyeoverthink/sva-gate extract request.json

# Seal secrets & scan for prompt injection
npx @eyeoverthink/sva-gate seal "Patient SSN 123-45-6789 key sk-ant-api03-abcdefghijklmnop1234567890"

# Demo cross-token split-secret streaming redaction
npx @eyeoverthink/sva-gate stream-demo

# Mint a signed SVA-ER/1 receipt + OPEG/1 envelope
npx @eyeoverthink/sva-gate mint '{"answer":42,"unit":"ms"}'

# Verify an SVA-ER/1 OR IETF AER-1 v0.4 receipt offline
npx @eyeoverthink/sva-gate verify receipt.json [deliverable.json]

# Evaluate an OPEG/1 gate or SVA-JEV/1 judge envelope fail-closed
npx @eyeoverthink/sva-gate gate opeg-envelope.json
npx @eyeoverthink/sva-gate judge jev-envelope.json
```

---

## 3. JS / TypeScript SDK (`0` Dependencies)

```js
import {
  mintSvaEr1,
  verifyAnyReceipt,
  evaluateOpeg1,
  evaluateSvaJev1,
  StreamSealGuard,
  JEV_SEMANTICS,
} from '@eyeoverthink/sva-gate';

// 1. Mint & verify an SVA-ER/1 receipt + OPEG/1 S4_COMMIT envelope
const { receipt, deliverable, opegEnvelope, publicKeyHex } = mintSvaEr1({ rSan: { ok: true, value: 42 } });
// Name the key you trust. The verifier never trusts the key inside the receipt by itself.
const trust = { expectedPublicKeys: [publicKeyHex] };
console.log(verifyAnyReceipt(receipt, { deliverable, ...trust })); // { format: 'sva-er/1', ok: true, outcome: 'verified', trust: 'pinned', ... }
console.log(evaluateOpeg1(opegEnvelope, trust));                // { ok: true, gate: 'pass', ... }
console.log(verifyAnyReceipt(receipt, { deliverable }));        // { ok: false, outcome: 'integrity_only', ... } — intact, signer not trusted

// 2. Seal split-token API keys across streaming chunks
const sg = new StreamSealGuard();
const safe = ['Key sk-', 'ant-api03-abcdefghijklmnop1234567890 ok'].map((c) => sg.push(c)).join('') + sg.flush();
// -> 'Key ⟦SECRET_1⟧ ok'. Put values back only in text a person you trust will read; strict ignores bare EMAIL_1 etc.
const restored = sg.session.unseal(modelReply, { strict: true });

// 3. Enforce SVA-JEV/1 epistemic judge gates
const verdict = evaluateSvaJev1({
  spec: 'sva-jev/1',
  semantics: JEV_SEMANTICS,
  mode: 'claim_trace',
  ledgerTexts: ['[stage 1] Enforce 80% quorum via verify_run.'],
  briefText: 'Enforce 80% quorum with 9999 retries via invented_helper_v2.',
  plantedFakes: [{ id: 'fake-1', verdict: 'unsupported' }],
});
// -> { ok: false, newTerms: ['9999', 'invented_helper_v2'], ... }
```

---

## Crystal Extractor

`sva_crystal_extract` (JS: `crystalExtract`, `CrystalExtractor`, `verifyCrystalExtraction`; subpath `@eyeoverthink/sva-gate/crystal`) turns many documents of one template into trusted numeric fields, with no model call on repeat runs:

1. **Seal** the raw document with the EMA/1 membrane. Everything after this step reads only the sealed text, so a raw secret cannot reach a crystal, a field or a receipt. Examples and negatives are sealed before induction too.
2. **Crystallize**: induce a deterministic VSC/1 crystal from at least 2 solved `{ task, input }` examples (leave-one-out must pass), or reuse one. A crystal carries its binder spec, the wording it was verified on, and a content hash (`crystalId`); a crystal whose id does not match its content is rejected. Pass `crystalId` (cached in the server process) or the whole `crystal` object back to skip induction.
3. **OPEG gate**: the fields are checked against your policy (`required`, `ranges`, `integers`, egress audit) and packed into an OPEG/1 `S4_COMMIT` envelope that `evaluateOpeg1` evaluates fail-closed. A blocked extraction releases `fields: null`; its envelope is marked `BLOCKED`, so the stock `sva_check_opeg` blocks it too.
4. **Receipt**: an SVA-ER/1 receipt over R_san (`sealedInputSha256`, `crystalId`, `crystalSha256`, OPEG verdict, `outputSha256`, `llmTokens: 0`) is minted and verified at once. A blocked or refused extraction is receipted with its reasons.

```js
import { CrystalExtractor, verifyCrystalExtraction } from '@eyeoverthink/sva-gate';

const x = new CrystalExtractor({ seedHex });              // one key, one crystal cache
const first = x.extract(doc, { examples, skill });        // induces a crystal
const next = x.extract(doc2, { crystalId: first.crystalId }); // reuse: 0 LLM tokens, no induction
// next.ok, next.fields, next.opeg.gate, next.receipt, next.verification

// Later, anywhere: check the receipt against YOUR pinned key and the things you hold.
verifyCrystalExtraction({ receipt: next.receipt, deliverable: next.deliverable,
  expectedPublicKeys: [myKey], sealedText: next.sealed.sealedText, crystal: next.crystal, fields: next.fields });
```

**Limits (measured, not hidden).** The binder extracts **numbers** (currency, percent, plain with units) from templated single-paragraph documents; it does not extract names or free text. A document that uses wording, number shapes, units or quantity/negation words the examples never used is refused, not guessed. The seal step is the regex membrane: a digit run it does not recognise (for example a card number that fails the Luhn check) stays a number and makes the document refuse on shape, which fails closed. With no `expectedPublicKeys`/`seedHex`, the receipt is pinned to the key that just signed it, which proves integrity only; pin your own key for independent trust (`verification.pinnedTo` says which).

### Benchmark

Reproduce with `npm run bench:crystal` (zero dependencies; every figure is measured by the script; see [benchmarks/README.md](benchmarks/README.md)). Run below: 4 template families, 2000 seeded documents with PII and secret-shaped strings mixed in (92% on-template, 5% off-template, 3% prompt-injection), plus 200 cold inductions. The full pipeline (seal, extract, OPEG, mint, verify) is timed in every row unless noted.

Node v24.24.0 on linux x64, Intel(R) Xeon(R) Processor (8 cores, 16 GB), seed 20261217, 2026-12-17T19:33:54.005Z

| Path (full pipeline unless noted) | samples | avg ms | p50 ms | p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Cold: fresh extractor, induce from 5 examples + extract | 200 | 2.753 | 2.672 | 3.337 |
| Warm: cached crystal, extract (mixed on/off-template stream) | 1996 | 1.716 | 1.685 | 1.968 |
| Bare applyCrystal on pre-sealed text (no seal/policy/receipt) | 1853 | 0.036 | 0.034 | 0.044 |
| Seal step alone | 1853 | 0.022 | 0.022 | 0.033 |

| Metric | Value |
| --- | ---: |
| Warm throughput | 581 docs/sec (2000 docs in 3440 ms, one thread) |
| Crystal reuse hit rate | 99.79% (1932 hits / 1936 crystal lookups; 4 inductions) |
| LLM tokens on crystallized runs | 0 (network calls during run: 0) |
| Warm stage avg ms: seal / extract / opeg+policy / mint+gate / verify | 0.050 / 0.066 / 0.021 / 0.914 / 0.682 |
| Seal + OPEG + receipt + verify share of warm pipeline | 96.2% (1.665 ms of 1.734 ms) |
| Warm pipeline vs bare extract | 48.1x |
| On-template docs extracted exactly right | 1853 / 1853 |
| Off-template docs blocked (receipted) | 83 / 83 |
| Prompt-injection docs blocked (receipted) | 64 / 64 |
| Raw PII / secret strings found in any output | 0 of 3075 injected strings checked |

Reading it honestly: the extraction itself is about 0.04 ms; almost all of the warm time is the Ed25519 receipt (mint, gate, verify), which is the point of the tool. Cold induction only adds about 0.9 ms here because the examples are tiny. Numbers are from one machine and vary with hardware; three consecutive runs on it gave 576, 581 and 586 docs/sec.

## 4. Pure Python 3.10+ Companion (`python/`)

Zero `pip` dependencies (standard library only):

```bash
pip install ./python
python -m unittest discover -s python/tests -v
```

```python
from sva_gate import JEV_SEMANTICS, evaluate_sva_jev1
res = evaluate_sva_jev1({
    "spec": "sva-jev/1",
    "semantics": JEV_SEMANTICS,
    "mode": "calibration",
    "answered": 36, "total": 36, "right": 33, "realFound": 12, "realTotal": 12,
})
```

---

## Honest Limits

- **The privacy membrane is regex-based.** It misses IPv6 addresses, SSNs written without dashes and names without a title. Default (lenient) `unseal` also restores `[EMAIL_1]`, `<EMAIL_1>` and the bare word `EMAIL_1`, so any text that names a placeholder receives the real value; use `{ strict: true }` for text shown to others. The streaming guard emits each word when the next whitespace arrives, and only holds what a detector could recognise.
- **The skill binder gates a fixed list of quantity and negation words before numbers**, not every meaning-changing phrase; treat a routed answer as a draft for templated tasks only.
- **The Crystal Extractor reads numbers only**, refuses anything off-template, and inherits the regex membrane's limits (see [Crystal Extractor](#crystal-extractor)).
- **The prompt-injection scan is a keyword list.** Paraphrases, other languages and homoglyphs score 0.

- **Signatures prove post-signing integrity and key possession**, not that a compromised host didn't fabricate data prior to signing. Local unsynced clocks are explicitly labeled `unattested`.
- **`SVA-JEV/1` verdicts are stamped `stability-signal-not-correctness`** — multi-model consensus is never proof of truth.
- **Deterministic `new_terms` catches invented numbers and code identifiers**, not subtle semantic paraphrasing.

## Related Repositories & Live Offline Playgrounds

- **Open Standards & 5 Zero-Backend Browser Labs:** https://eyeoverthink.github.io/sva-standard/ (`eyeoverthink/sva-standard`)
- **Calibrated Epistemic Judge Pipeline:** https://github.com/eyeoverthink/logic-chain-judge

## License

Apache-2.0 — see [LICENSE](LICENSE).
