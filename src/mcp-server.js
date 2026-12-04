// Zero-dependency stdio JSON-RPC 2.0 MCP Server for @eyeoverthink/sva-gate.
// Exposes 6 deterministic verification tools spanning all 3 SVA layers:
//   1. sva_seal_text         (EMA/1 privacy membrane + StreamSealGuard + injection scan)
//   2. sva_mint_receipt      (SVA-ER/1 Ed25519 + RFC 6962 Merkle receipt & OPEG/1 envelope)
//   3. sva_verify_receipt    (SVA-ER/1 & AER-1 v0.4 verifier; AER-1 = individual Internet-Draft draft-zambo-aer1-26)
//   4. sva_opeg_check        (OPEG/1 S4_COMMIT fail-closed execution gate)
//   5. sva_judge_audit       (SVA-JEV/1 calibrated epistemic judge & planted-fake gate)
//   6. sva_crystallize_skill (VSC/1 zero-LLM binder induction + leave-one-out check)

import readline from 'node:readline';
import fs from 'node:fs';
import { mintSvaEr1, verifyAnyReceipt, evaluateOpeg1 } from './receipt.js';
import { detect, SealSession, StreamSealGuard, scanInjection } from './membrane.js';
import { evaluateSvaJev1 } from './lib/judge-verify.js';
import { induce, leaveOneOut, explainApply, novelWording } from './lib/binder-induction.js';

// Read from package.json so serverInfo never drifts from the published version (it said 2.0.0 in 2.0.2).
const PKG_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const SERVER_INFO = {
  name: '@eyeoverthink/sva-gate',
  version: PKG_VERSION,
};

export const MCP_TOOLS = [
  {
    name: 'sva_seal_text',
    description: 'Seal PII and secrets (emails, SSNs, API keys, phones) into typed placeholders with zero-leak audit and prompt-injection scan. Optionally pass chunks[] to run StreamSealGuard across token boundaries.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Plain text to seal before cloud egress.' },
        chunks: { type: 'array', items: { type: 'string' }, description: 'Optional streaming token chunks to seal via StreamSealGuard.' },
      },
    },
  },
  {
    name: 'sva_mint_receipt',
    description: 'Mint an Ed25519-signed, RFC 6962 Merkle-proven SVA-ER/1 execution receipt and matching OPEG/1 S4_COMMIT envelope for a sanitized JSON result object (rSan).',
    inputSchema: {
      type: 'object',
      required: ['rSan'],
      properties: {
        rSan: { type: 'object', description: 'Sanitized result object to bind cryptographically.' },
        missionId: { type: 'string', description: 'Optional mission identifier.' },
        agencyName: { type: 'string', description: 'Optional agency/issuer display name.' },
        clockStatus: { type: 'string', enum: ['attested', 'drift', 'unattested'], description: 'Explicit clock honesty state (default: unattested).' },
        seedHex: { type: 'string', description: 'Optional 64-hex-char Ed25519 signing seed (ephemeral key generated if omitted).' },
        events: { type: 'array', items: { type: 'object' }, description: 'Optional execution log events to include in the Merkle tree.' },
      },
    },
  },
  {
    name: 'sva_verify_receipt',
    description: 'Verify an SVA-ER/1 receipt (Ed25519 + RFC 6962 Merkle + deliverable digest + RFC 3339 clock) OR an AER-1 v0.4 receipt (individual Internet-Draft draft-zambo-aer1-26) offline. AER-1 receipts carry no issuer signature and are reported as integrity_only.',
    inputSchema: {
      type: 'object',
      required: ['receipt'],
      properties: {
        receipt: { type: 'object', description: 'SVA-ER/1 or AER-1 v0.4 receipt JSON object.' },
        deliverable: { description: 'Optional deliverable string or JSON object to verify against deliverableSha256 (SVA-ER/1) or the outputs (AER-1).' },
        expectedPublicKeys: { type: 'array', items: { type: 'string' }, description: 'Hex Ed25519 key(s) allowed to have signed. Without them an intact receipt is reported as integrity_only (ok: false), because anyone can mint an intact receipt with their own key.' },
        allowUnpinned: { type: 'boolean', description: 'Accept any signer (1.x behaviour). For demos and migration only; the result says trust: unpinned.' },
      },
    },
  },
  {
    name: 'sva_opeg_check',
    description: 'Evaluate an OPEG/1 S4_COMMIT gate envelope fail-closed. Blocks DIRECT_INFERENCE, tampered rSan payloads, and invalid SVA-ER/1 or AER-1 v0.4 receipts.',
    inputSchema: {
      type: 'object',
      required: ['envelope'],
      properties: {
        envelope: { type: 'object', description: 'OPEG/1 S4_COMMIT envelope JSON object.' },
        expectedPublicKeys: { type: 'array', items: { type: 'string' }, description: 'Hex Ed25519 key(s) allowed to have signed. Without them an intact receipt is reported as integrity_only (ok: false), because anyone can mint an intact receipt with their own key.' },
        allowUnpinned: { type: 'boolean', description: 'Accept any signer (1.x behaviour). For demos and migration only; the result says trust: unpinned.' },
      },
    },
  },
  {
    name: 'sva_judge_audit',
    description: 'Evaluate an SVA-JEV/1 epistemic judge envelope (calibration Wilson 95% CI, independent JEV vote with author self-vote exclusion, verbatim >=12-char quote check, or planted-fake + zero-LLM new_terms claim trace).',
    inputSchema: {
      type: 'object',
      required: ['envelope'],
      properties: {
        envelope: { type: 'object', description: 'SVA-JEV/1 envelope with spec="sva-jev/1", semantics="stability-signal-not-correctness", and mode.' },
      },
    },
  },
  {
    name: 'sva_crystallize_skill',
    description: 'Induce a zero-LLM deterministic parameter binder from positive/negative examples, check leave-one-out accuracy, and optionally test binding against a new task string.',
    inputSchema: {
      type: 'object',
      required: ['examples'],
      properties: {
        examples: {
          type: 'array',
          items: {
            type: 'object',
            required: ['task', 'input'],
            properties: {
              task: { type: 'string' },
              input: { type: 'object' },
            },
          },
          description: 'Array of solved positive { task, input } examples.',
        },
        negatives: {
          type: 'array',
          items: { type: 'object', properties: { task: { type: 'string' } } },
          description: 'Optional refused near-miss { task } counter-examples.',
        },
        skill: { type: 'object', description: 'Optional skill schema with params.properties metadata.' },
        testTask: { type: 'string', description: 'Optional novel task string to test binder extraction and near-miss rejection.' },
      },
    },
  },
];

function runTool(name, args = {}) {
  switch (name) {
    case 'sva_seal_text': {
      if (Array.isArray(args.chunks) && args.chunks.length > 0) {
        const sg = new StreamSealGuard();
        const sealed = args.chunks.map((c) => sg.push(String(c))).join('') + sg.flush();
        const fullRaw = args.chunks.map(String).join('');
        return {
          mode: 'stream',
          sealed,
          audit: sg.session.audit(sealed),
          injection: scanInjection(fullRaw),
        };
      }
      const text = String(args.text ?? '');
      const findings = detect(text);
      const session = new SealSession();
      const sealed = session.apply(text, findings);
      return {
        mode: 'single',
        sealed,
        findingsCount: findings.length,
        audit: session.audit(sealed),
        injection: scanInjection(text),
      };
    }
    case 'sva_mint_receipt': {
      return mintSvaEr1({
        rSan: args.rSan,
        missionId: args.missionId,
        agencyName: args.agencyName,
        clockStatus: args.clockStatus || 'unattested',
        seedHex: args.seedHex || null,
        events: Array.isArray(args.events) ? args.events : [],
      });
    }
    case 'sva_verify_receipt': {
      return verifyAnyReceipt(args.receipt, { deliverable: args.deliverable ?? null, expectedPublicKeys: args.expectedPublicKeys ?? null, allowUnpinned: args.allowUnpinned === true });
    }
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
      const skill = args.skill && typeof args.skill === 'object' ? args.skill : { params: { properties: {} } };
      const induced = induce(pos, neg, skill);
      const spec = induced?.spec || null;
      const looRows = spec ? leaveOneOut(pos, neg, skill) : [];
      const looPassed = looRows.filter((r) => r.ok).length;
      const loo = { passed: looPassed, total: looRows.length, ok: looRows.length > 0 && looPassed === looRows.length };
      const out = { induced: Boolean(spec), error: induced?.error ?? null, leaveOneOut: loo, spec };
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
          result: {
            content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
            isError: false,
          },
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
