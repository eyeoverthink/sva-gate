// Zero-dependency stdio JSON-RPC 2.0 MCP Server for @eyeoverthink/sva-gate.
// Exposes 7 deterministic verification tools spanning all 3 SVA layers:
//   1. sva_seal_text         (EMA/1 privacy membrane + StreamSealGuard + injection scan)
//   2. sva_mint_receipt      (SVA-ER/1 Ed25519 + RFC 6962 Merkle receipt & OPEG/1 envelope)
//   3. sva_verify_receipt    (SVA-ER/1 & AER-1 v0.4 verifier; AER-1 = individual Internet-Draft draft-zambo-aer1-26)
//   4. sva_check_opeg        (OPEG/1 S4_COMMIT fail-closed execution gate)
//   5. sva_judge_audit       (SVA-JEV/1 calibrated epistemic judge & planted-fake gate)
//   6. sva_crystallize_skill (VSC/1 zero-LLM binder induction + leave-one-out check)
//   7. sva_crystal_extract   (Crystal Extractor: seal -> crystallize -> OPEG -> receipt in one call, 0 LLM tokens)

import readline from 'node:readline';
import fs from 'node:fs';
import { mintSvaEr1, verifyAnyReceipt, evaluateOpeg1 } from './receipt.js';
import { detect, SealSession, StreamSealGuard, scanInjection, auditSealedOutput } from './membrane.js';
import { evaluateSvaJev1 } from './lib/judge-verify.js';
import { induce, leaveOneOut, explainApply, novelWording } from './lib/binder-induction.js';
import { CrystalExtractor } from './lib/crystal-extractor.js';

// Read from package.json so serverInfo never drifts from the published version (it said 2.0.0 in 2.0.2).
const PKG_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const SERVER_INFO = {
  name: '@eyeoverthink/sva-gate',
  version: PKG_VERSION,
};

export const MCP_TOOLS = [
  {
    name: 'sva_seal_text',
    title: 'Seal PII, Secrets, and Prompt-Injection Vectors (EMA/1)',
    description:
      'Redact PII (emails, SSNs, DOB, MRN, cards, bank accounts) and API credentials into deterministic typed placeholders while scanning for prompt injection and hidden Unicode characters. Call this before passing untrusted input or streaming output across an LLM or tool boundary; do not use for signing post-execution deliverables (use sva_mint_receipt) or gating final answers (use sva_check_opeg). Supply either text for a single string or chunks for streaming (chunks takes precedence if both are set); executes offline in memory and fails closed with verdict ALLOW, QUARANTINE (on injection), or BLOCK (on unsealed canary leaks).',
    annotations: {
      title: 'Seal PII & Scan Prompt Injection (EMA/1)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: {
          type: 'string',
          description: 'Raw untrusted input string to scan for PII, API secrets, and hidden Unicode injection characters.',
        },
        chunks: {
          type: 'array',
          items: { type: 'string', description: 'Individual token chunk to feed sequentially through StreamSealGuard.' },
          description: 'Optional ordered token chunks for cross-boundary split-secret redaction via StreamSealGuard; omit when sealing a single complete string in text.',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'verdict', 'mode', 'sealed', 'sealedText', 'audit', 'injection'],
      properties: {
        ok: { type: 'boolean', description: 'True only when verdict is ALLOW (zero unsealed egress leaks and no suspicious prompt-injection/hidden-Unicode flags).' },
        verdict: {
          type: 'string',
          enum: ['ALLOW', 'QUARANTINE', 'BLOCK'],
          description: 'Fail-closed security decision: ALLOW when clean, QUARANTINE on prompt/Unicode injection, BLOCK on unsealed canary leak.',
        },
        mode: { type: 'string', enum: ['single', 'stream'], description: 'Sealing mode used (single string or streaming chunks).' },
        sealed: { type: 'string', description: 'Sanitized text with secrets and PII replaced by deterministic typed placeholders.' },
        sealedText: { type: 'string', description: 'Alias of sealed for structured-output clients expecting sealedText.' },
        findingsCount: { type: 'integer', minimum: 0, description: 'Count of PII and secret spans detected in single-string mode.' },
        audit: {
          type: 'object',
          required: ['clean', 'leaks'],
          properties: {
            clean: { type: 'boolean', description: 'True only when independent post-seal prefix canaries find zero surviving secrets.' },
            leaks: {
              type: 'array',
              items: { type: 'string', description: 'Triggered canary rule identifier.' },
              description: 'Independent canary leak codes detected in sealedText (empty when clean is true).',
            },
          },
          description: 'Independent post-redaction egress canary report.',
        },
        injection: { type: 'object', description: 'Prompt-injection and hidden-Unicode scan result ({ score, flags, suspicious }).' },
      },
    },
  },
  {
    name: 'sva_mint_receipt',
    title: 'Mint Ed25519 Merkle Execution Receipt (SVA-ER/1)',
    description:
      'Mint an Ed25519-signed, RFC 6962 Merkle-proven cryptographic execution receipt (SVA-ER/1) and matching OPEG/1 S4_COMMIT envelope over a sanitized result (rSan). Call this immediately after deterministic tool or code execution produces a verified deliverable; do not use to validate an existing receipt (use sva_verify_receipt) or to redact raw PII prior to execution (use sva_seal_text). Runs offline in memory and is non-idempotent: each call stamps a fresh wall-clock timestamp into the signed statement (producing a unique Merkle root), and generates an ephemeral Ed25519 keypair unless a 64-hex seedHex is supplied.',
    annotations: {
      title: 'Mint Signed SVA-ER/1 Execution Receipt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['rSan'],
      properties: {
        rSan: { type: 'object', description: 'Sanitized deterministic execution output payload (R_san) bound into the Merkle tree and signed.' },
        missionId: { type: 'string', description: 'Optional mission identifier stamped in the receipt.' },
        agencyName: { type: 'string', description: 'Optional agency or issuer display name.' },
        clockStatus: { type: 'string', enum: ['attested', 'drift', 'unattested'], description: 'Explicit clock honesty state (default: unattested).' },
        seedHex: { type: 'string', description: 'Optional 64-hex-char Ed25519 signing seed; an ephemeral keypair is generated when omitted.' },
        events: {
          type: 'array',
          items: { type: 'object', description: 'Execution log event committed as an RFC 6962 0x00 Merkle leaf.' },
          description: 'Optional ordered execution log events to commit into the RFC 6962 Merkle root.',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'receipt', 'deliverable', 'opegEnvelope', 'publicKeyHex', 'fxId'],
      properties: {
        ok: { type: 'boolean', description: 'True when the Ed25519 signature, Merkle root, and OPEG/1 envelope were minted cleanly.' },
        receipt: { type: 'object', description: 'Signed SVA-ER/1 receipt containing Ed25519 signature, public key, RFC 6962 Merkle root, and clock status.' },
        deliverable: { type: 'string', description: 'Canonicalized deliverable JSON string committed by SHA-256 digest inside the receipt.' },
        opegEnvelope: { type: 'object', description: 'Ready-to-evaluate OPEG/1 S4_COMMIT envelope pairing the sanitized result with the minted receipt.' },
        publicKeyHex: { type: 'string', description: '64-hex Ed25519 public key used to sign the receipt.' },
        fxId: { type: 'string', description: 'Short deterministic key fingerprint identifier derived from publicKeyHex.' },
      },
    },
  },
  {
    name: 'sva_verify_receipt',
    title: 'Verify SVA-ER/1 or AER-1 Cryptographic Receipt',
    description:
      'Verify offline Ed25519 signature validity, RFC 6962 Merkle inclusion proofs, and deliverable digest binding for an SVA-ER/1 or AER-1 v0.4 receipt. Call this when auditing a standalone cryptographic receipt against caller-pinned keys; do not use to mint new receipts (use sva_mint_receipt) or enforce OPEG/1 pre-answer grounding gates (use sva_check_opeg). Runs offline in memory and fails closed on 1-byte tampering or small-order keys; pass expectedPublicKeys for pinned trust (omitting it holds intact receipts at integrity_only with ok: false unless allowUnpinned: true is set for demos).',
    annotations: {
      title: 'Verify SVA-ER/1 or AER-1 Receipt Offline',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['receipt'],
      properties: {
        receipt: { type: 'object', description: 'Parsed SVA-ER/1 or AER-1 v0.4 receipt JSON object.' },
        deliverable: { description: 'Optional deliverable string or JSON object to verify against deliverableSha256 (SVA-ER/1) or outputs (AER-1).' },
        expectedPublicKeys: {
          type: 'array',
          items: { type: 'string', description: 'Trusted 64-hex Ed25519 public key.' },
          description: 'Hex Ed25519 public key(s) allowed to have signed; without them an intact receipt returns integrity_only (ok: false).',
        },
        allowUnpinned: { type: 'boolean', description: 'Accept any valid non-small-order signer (1.x compatibility for demos and migration only).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'outcome'],
      properties: {
        ok: { type: 'boolean', description: 'True only when cryptographic signature, Merkle proof, deliverable digest, and pinned signer trust all pass.' },
        outcome: {
          type: 'string',
          enum: ['verified', 'verification_failed', 'rejected_malformed', 'integrity_only', 'untrusted_signer'],
          description: 'Exact deterministic verification outcome code.',
        },
        deliverable: { type: 'string', description: 'Deliverable hash check status (verified, not_checked, or verification_failed).' },
        clock: { type: 'string', description: 'Clock honesty status (attested, drift, unattested, or verification_failed).' },
        trust: { type: 'string', description: 'Signer trust classification (pinned, unpinned, unsigned, or rejected).' },
        reason: { type: 'string', description: 'Diagnostic explanation when verification fails or is held at integrity_only.' },
      },
    },
  },
  {
    name: 'sva_check_opeg',
    title: 'Enforce OPEG/1 Fail-Closed Pre-Commit Execution Gate',
    description:
      'Evaluate an OPEG/1 S0-S4 execution-grounding envelope fail-closed before committing a quantitative, security, or tool-backed agent answer. Call this as the pre-commit gate to block ungrounded DIRECT_INFERENCE claims, mutated R_san digests, or invalid receipts; use sva_verify_receipt for standalone receipts without an OPEG/1 envelope and sva_judge_audit for multi-agent prose review. Runs offline in memory and returns ok: false with gate "blocked" (or "integrity_only" when expectedPublicKeys is omitted without allowUnpinned: true) plus an exact reason string on any failure.',
    annotations: {
      title: 'Evaluate OPEG/1 Pre-Commit Gate',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope'],
      properties: {
        envelope: { type: 'object', description: 'OPEG/1 S4_COMMIT envelope JSON object with execution mode, sanitized R_san payload, and attached receipt.' },
        expectedPublicKeys: {
          type: 'array',
          items: { type: 'string', description: 'Trusted 64-hex Ed25519 public key.' },
          description: 'Hex Ed25519 public key(s) allowed to have signed the embedded receipt.',
        },
        allowUnpinned: { type: 'boolean', description: 'Accept any valid non-small-order signer (demos and 1.x migration only).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'gate', 'receiptFormat'],
      properties: {
        ok: { type: 'boolean', description: 'True only when the envelope reaches S4_COMMIT with a verified cryptographic receipt and intact R_san digest.' },
        gate: { type: 'string', enum: ['pass', 'blocked', 'integrity_only'], description: 'Fail-closed OPEG/1 gate decision.' },
        receiptFormat: { type: 'string', description: 'Detected embedded receipt format (sva-er/1, aer-1, or none).' },
        reason: { type: 'string', description: 'Exact rejection or pass reason.' },
        receiptOutcome: { description: 'Underlying receipt verification result object or null.' },
      },
    },
  },
  {
    name: 'sva_judge_audit',
    title: 'Audit Multi-Agent Claims & Calibration (SVA-JEV/1)',
    description:
      'Audit multi-model review panels and evidence-backed briefs deterministically using Wilson 95% CI calibration, author self-vote exclusion, verbatim >=12-char quote checks, planted-fake traps, and invented-term scanning under SVA-JEV/1. Call this when auditing architectural plans, peer critiques, or claim-trace summaries; do not use for cryptographic receipts (use sva_verify_receipt) or execution gating (use sva_check_opeg). Runs with zero LLM calls, stamps verdicts as stability-signal-not-correctness, and returns { ok: false, mode, reason } fail-closed without throwing on malformed envelopes, missing semantics, or failed quotes.',
    annotations: {
      title: 'Audit Epistemic Judge Envelope (SVA-JEV/1)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope'],
      properties: {
        envelope: {
          type: 'object',
          description:
            'SVA-JEV/1 evaluation envelope. Required on all modes: spec="sva-jev/1", semantics="stability-signal-not-correctness", and mode ("calibration" | "vote" | "quote_check" | "claim_trace"). Mode fields: (1) calibration: { answered, total, right, realFound, realTotal } (all integers); (2) vote: { author: string, ballots: Record<voterId, "decide"|"noise"|"settled">, declaredDecision: "settled"|"escalate_human" }; (3) quote_check: { document: string, verdicts: Array<{ id: string, met: boolean, quote?: string }>, declaredMetCount: integer }; (4) claim_trace: { ledgerTexts: string[], briefText: string, plantedFakes: Array<{ id: string, verdict: "supported"|"unsupported"|"contradicted" }>, allowNewTerms?: boolean }.',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'mode'],
      properties: {
        ok: { type: 'boolean', description: 'True only when all SVA-JEV/1 rules for the selected mode pass.' },
        mode: { type: 'string', description: 'Evaluated SVA-JEV/1 audit mode.' },
        reason: { type: 'string', description: 'Exact rejection diagnostic when ok is false.' },
      },
    },
  },
  {
    name: 'sva_crystallize_skill',
    title: 'Induce Zero-LLM Deterministic Parameter Binder (VSC/1)',
    description:
      'Induce a deterministic, zero-LLM numeric parameter extraction binder from solved task examples, validate it via leave-one-out cross-check, and optionally test binding against testTask under VSC/1. Call this when compiling repeated numeric tasks (currency $, percent %, or plain numbers, e.g. { task: "A $100 item is 20% off", input: { price: 100, discount: 0.2 } }) into a zero-token extractor; do not use for string-valued slots or receipt signing (use sva_mint_receipt). Pass >=2 solved examples with numeric input values (string inputs fail closed) plus optional negatives, skill schema, and testTask; runs offline in memory and returns { ok: false, induced: false, error } or testResult.refused on unseen modifiers/negations or ambiguity.',
    annotations: {
      title: 'Crystallize Zero-LLM Skill Binder (VSC/1)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['examples'],
      properties: {
        examples: {
          type: 'array',
          items: {
            type: 'object',
            required: ['task', 'input'],
            properties: {
              task: { type: 'string', description: 'Natural-language task prompt from a solved run.' },
              input: { type: 'object', description: 'Verified structured parameter map for this task.' },
            },
            description: 'Solved positive { task, input } training example.',
          },
          description: 'Array of solved positive { task, input } examples sharing a repeatable pattern.',
        },
        negatives: {
          type: 'array',
          items: {
            type: 'object',
            properties: { task: { type: 'string', description: 'Near-miss prompt that must be rejected.' } },
            description: 'Refused near-miss { task } counter-example.',
          },
          description: 'Optional refused near-miss { task } counter-examples.',
        },
        skill: { type: 'object', description: 'Optional skill schema with params.properties metadata.' },
        testTask: { type: 'string', description: 'Optional novel task string to test binder extraction and near-miss refusal diagnostics.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'induced', 'leaveOneOut'],
      properties: {
        ok: { type: 'boolean', description: 'True when a binder was induced and achieved 100% leave-one-out accuracy.' },
        induced: { type: 'boolean', description: 'Whether a deterministic binder spec was induced.' },
        error: { description: 'Induction failure message or null.' },
        leaveOneOut: { type: 'object', description: 'Leave-one-out cross-validation summary ({ passed, total, ok }).' },
        spec: { description: 'Induced deterministic binder specification object or null.' },
        testResult: { type: 'object', description: 'Optional binding and refusal diagnostic for testTask.' },
      },
    },
  },
  {
    name: 'sva_crystal_extract',
    title: 'Crystal Extractor: Seal, Crystallize, OPEG-Gate and Receipt a Numeric Extraction (0 LLM tokens)',
    description:
      'Extract numeric fields (currency, percent, plain numbers with units) from a templated document in one fail-closed call that chains four steps: (1) seal PII and secrets with the EMA/1 membrane, so nothing raw reaches a crystal or a field; (2) crystallize, which induces a deterministic VSC/1 extraction crystal from >=2 solved { task, input } examples with leave-one-out verification, or reuses one (pass back crystal or crystalId) so repeat runs make no model call; (3) gate the fields against your policy with OPEG/1; (4) mint and verify an SVA-ER/1 receipt binding the sealed-input hash, crystal id and hash, OPEG verdict and output hash. Call this to turn many documents of one template into trusted structured fields; do not use it for names or free text (it extracts numbers only), for sealing alone (use sva_seal_text) or for auditing a receipt you already hold (use sva_verify_receipt). Runs offline in memory; a blocked extraction (BLOCK or QUARANTINE seal, novel wording, policy violation) returns ok: false, fields: null and a receipt that records why. The receipt is pinned to the server key unless you pass expectedPublicKeys or seedHex.',
    annotations: {
      title: 'Crystal Extractor (seal, crystallize, OPEG, receipt)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['text'],
      properties: {
        text: { type: 'string', description: 'Raw untrusted document to extract from. It is sealed before anything else touches it.' },
        examples: {
          type: 'array',
          items: {
            type: 'object',
            required: ['task', 'input'],
            properties: {
              task: { type: 'string', description: 'Example document text (sealed before induction).' },
              input: { type: 'object', description: 'Verified numeric fields for that document, e.g. { price: 100, d1: 0.2 }.' },
            },
            description: 'Solved { task, input } example.',
          },
          description: 'At least 2 solved examples; used to induce a crystal when none is supplied. Identical examples are served from the in-process cache.',
        },
        negatives: {
          type: 'array',
          items: { type: 'object', properties: { task: { type: 'string', description: 'Near-miss document that must be refused.' } }, description: 'Refused near-miss { task }.' },
          description: 'Optional near-miss documents the crystal must refuse.',
        },
        skill: { type: 'object', description: 'Optional { name, params: { properties } } schema; a field described as a decimal fraction is read as percent / 100.' },
        crystal: { type: 'object', description: 'A crystal returned by an earlier call. Its id must match its content or it is rejected. Takes precedence over crystalId and examples.' },
        crystalId: { type: 'string', description: 'Id of a crystal cached by this server process (from an earlier call).' },
        policy: {
          type: 'object',
          description: 'Optional OPEG policy: { required?: string[], ranges?: { field: { min?, max? } }, integers?: string[], allowQuarantine?: boolean }.',
        },
        missionId: { type: 'string', description: 'Optional mission identifier stamped in the receipt.' },
        agencyName: { type: 'string', description: 'Optional issuer display name.' },
        clockStatus: { type: 'string', enum: ['attested', 'drift', 'unattested'], description: 'Explicit clock honesty state (default: unattested).' },
        seedHex: { type: 'string', description: 'Optional 64-hex-char Ed25519 signing seed; the server process key is used when omitted.' },
        expectedPublicKeys: {
          type: 'array',
          items: { type: 'string', description: 'Trusted 64-hex Ed25519 public key.' },
          description: 'Keys the receipt must be signed by. Omit to pin to the key that just signed it (integrity only, not independent trust).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'status', 'fields', 'llmTokens', 'sealed', 'opeg', 'receipt', 'verification'],
      properties: {
        ok: { type: 'boolean', description: 'True only when sealing was clean, extraction succeeded, policy and OPEG/1 passed, and the receipt verified.' },
        status: { type: 'string', enum: ['extracted', 'blocked'], description: 'Fail-closed outcome.' },
        stage: { description: 'Where it stopped (seal, crystallize, extract, policy, receipt) or null when extracted.' },
        reasons: { type: 'array', items: { type: 'string', description: 'Machine-readable reason code.' }, description: 'Why a blocked extraction was blocked.' },
        fields: { description: 'Extracted numeric fields, or null when blocked.' },
        llmTokens: { type: 'number', description: 'LLM tokens used by this call (always 0).' },
        sealed: { type: 'object', description: 'Seal step result: verdict, redactions, audit, injection scan, sealedText and its sha256 (raw input is never returned).' },
        crystal: { description: 'The crystal used (pass back as crystal, or its crystalId, to reuse it with no induction) or null.' },
        crystalId: { description: 'Crystal id or null.' },
        crystalSource: { description: 'induced, cache, provided or null.' },
        reused: { type: 'boolean', description: 'True when no induction ran for this call.' },
        induction: { type: 'object', description: 'Whether induction ran, its leave-one-out result and error.' },
        opeg: { type: 'object', description: 'OPEG/1 gate decision (pass or blocked), reason and policy violations.' },
        receipt: { type: 'object', description: 'Signed SVA-ER/1 receipt over the extraction R_san.' },
        deliverable: { type: 'string', description: 'Canonical R_san JSON committed by the receipt.' },
        opegEnvelope: { type: 'object', description: 'OPEG/1 S4_COMMIT envelope (marked BLOCKED when the extraction was blocked).' },
        publicKeyHex: { type: 'string', description: '64-hex Ed25519 public key that signed the receipt.' },
        fxId: { type: 'string', description: 'Short key fingerprint.' },
        verification: { type: 'object', description: 'Receipt verification plus bindings to sealed input, crystal and output; pinnedTo says which key it was pinned to.' },
        timings: { type: 'object', description: 'Per-stage wall time in milliseconds.' },
      },
    },
  },
];

export const SVA_GATE_TOOLS = MCP_TOOLS;

export function formatMcpToolResult(resultPayload, isError = false) {
  return {
    isError,
    structuredContent: resultPayload,
    content: [{ type: 'text', text: JSON.stringify(resultPayload, null, 2) }],
  };
}

let crystalExtractor = null;

function runTool(name, args = {}) {
  switch (name) {
    case 'sva_seal_text': {
      const mergeAudit = (sessionAudit, sealedText) => {
        const canary = auditSealedOutput(sealedText);
        const leaks = [...new Set([...(sessionAudit.leaks || []), ...(canary.leaks || [])])];
        return { clean: leaks.length === 0, leaks };
      };
      if (Array.isArray(args.chunks) && args.chunks.length > 0) {
        const sg = new StreamSealGuard();
        const sealed = args.chunks.map((c) => sg.push(String(c))).join('') + sg.flush();
        const fullRaw = args.chunks.map(String).join('');
        const audit = mergeAudit(sg.session.audit(sealed), sealed);
        const injection = scanInjection(fullRaw);
        const verdict = !audit.clean ? 'BLOCK' : (injection.suspicious ? 'QUARANTINE' : 'ALLOW');
        return {
          ok: verdict === 'ALLOW',
          verdict,
          mode: 'stream',
          sealed,
          sealedText: sealed,
          audit,
          injection,
        };
      }
      const text = String(args.text ?? '');
      const findings = detect(text);
      const session = new SealSession();
      const sealed = session.apply(text, findings);
      const audit = mergeAudit(session.audit(sealed), sealed);
      const injection = scanInjection(text);
      const verdict = !audit.clean ? 'BLOCK' : (injection.suspicious ? 'QUARANTINE' : 'ALLOW');
      return {
        ok: verdict === 'ALLOW',
        verdict,
        mode: 'single',
        sealed,
        sealedText: sealed,
        findingsCount: findings.length,
        audit,
        injection,
      };
    }
    case 'sva_mint_receipt': {
      return {
        ok: true,
        ...mintSvaEr1({
          rSan: args.rSan,
          missionId: args.missionId,
          agencyName: args.agencyName,
          clockStatus: args.clockStatus || 'unattested',
          seedHex: args.seedHex || null,
          events: Array.isArray(args.events) ? args.events : [],
        }),
      };
    }
    case 'sva_verify_receipt': {
      return verifyAnyReceipt(args.receipt, { deliverable: args.deliverable ?? null, expectedPublicKeys: args.expectedPublicKeys ?? null, allowUnpinned: args.allowUnpinned === true });
    }
    case 'sva_check_opeg':
    case 'sva_opeg_check': {
      return evaluateOpeg1(args.envelope, { expectedPublicKeys: args.expectedPublicKeys ?? null, allowUnpinned: args.allowUnpinned === true });
    }
    case 'sva_judge_audit': {
      return evaluateSvaJev1(args.envelope);
    }
    case 'sva_crystallize_skill': {
      const pos = (Array.isArray(args.examples) ? args.examples : []).map((e) => ({
        task: e.task,
        input: e.input ?? e.params,
      }));
      const neg = Array.isArray(args.negatives) ? args.negatives : [];
      const rawSkill = args.skill && typeof args.skill === 'object' ? args.skill : {};
      const skill = rawSkill.params?.properties
        ? rawSkill
        : { params: { properties: rawSkill.properties || {} } };
      const induced = induce(pos, neg, skill);
      const spec = induced?.spec || null;
      const looRows = spec ? leaveOneOut(pos, neg, skill) : [];
      const looPassed = looRows.filter((r) => r.ok).length;
      const loo = { passed: looPassed, total: looRows.length, ok: looRows.length > 0 && looPassed === looRows.length };
      const out = { ok: Boolean(spec && loo.ok), induced: Boolean(spec), error: induced?.error ?? null, leaveOneOut: loo, spec };
      if (spec && typeof args.testTask === 'string') {
        const { input: bound, refused, detail } = explainApply(spec, args.testTask);
        const novel = novelWording(pos, args.testTask);
        out.testResult = {
          routed: Boolean(bound && novel.length === 0),
          novelWordingRejected: novel.length > 0 || !bound,
          novelWords: novel,
          refused: refused ? { reason: refused, detail } : null,
          bound,
        };
      }
      return out;
    }
    case 'sva_crystal_extract': {
      if (typeof args.text !== 'string') throw new Error('sva_crystal_extract requires text (string)');
      // One extractor per server process: it caches crystals and holds the process signing key.
      crystalExtractor ??= new CrystalExtractor({ agencyName: 'sva-gate' });
      return crystalExtractor.extract(args.text, {
        examples: args.examples,
        negatives: args.negatives,
        skill: args.skill,
        crystal: args.crystal && typeof args.crystal === 'object' ? args.crystal : undefined,
        crystalId: args.crystalId,
        policy: args.policy,
        missionId: args.missionId,
        agencyName: args.agencyName,
        clockStatus: args.clockStatus,
        seedHex: args.seedHex || undefined,
        expectedPublicKeys: args.expectedPublicKeys,
      });
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function createMcpHandler() {
  return function handleRequest(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' } };
    }
    const { id, method, params } = msg;
    // Notifications have no id and expect no response
    if (id === undefined) return null;

    try {
      if (method === 'initialize') {
        const protocolVersion = typeof params?.protocolVersion === 'string' ? params.protocolVersion : '2025-03-26';
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion,
            capabilities: { tools: {} },
            serverInfo: SERVER_INFO,
          },
        };
      }
      if (method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const data = runTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: formatMcpToolResult(data, false),
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
          isError: true,
        },
      };
    }
  };
}

export function startStdioMcpServer(input = process.stdin, output = process.stdout) {
  const handle = createMcpHandler();
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = handle(parsed);
    if (resp !== null) {
      output.write(JSON.stringify(resp) + '\n');
    }
  });
  return rl;
}
