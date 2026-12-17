#!/usr/bin/env node
// @eyeoverthink/sva-gate CLI — Zero-dependency 3-layer AI verification CLI & stdio MCP server.

import fs from 'node:fs';
import {
  mintSvaEr1,
  verifyAnyReceipt,
  evaluateOpeg1,
  evaluateSvaJev1,
  detect,
  SealSession,
  StreamSealGuard,
  scanInjection,
  induce,
  leaveOneOut,
  applySpec,
  novelWording,
  startStdioMcpServer,
  crystalExtract,
  JEV_SEMANTICS,
} from '../src/index.js';

const USAGE = `sva-gate v1.0.0 — Zero-dependency 3-layer AI verification CLI & MCP server

Commands:
  sva-gate mcp                                     Start stdio JSON-RPC 2.0 MCP server (7 tools)
  sva-gate seal <text>                             Seal PII/secrets & scan for prompt injection
  sva-gate stream-demo                             Demonstrate StreamSealGuard cross-token sealing
  sva-gate mint <json-file | inline-json>          Mint SVA-ER/1 receipt + OPEG/1 S4_COMMIT envelope
  sva-gate verify <receipt.json> [deliverable] --key <hex>   Verify SVA-ER/1 or AER-1 v0.4 receipt offline
  sva-gate gate <opeg-envelope.json> --key <hex>             Evaluate OPEG/1 S4_COMMIT gate fail-closed
  sva-gate extract <request.json | inline-json> [--key <hex>] Crystal Extractor: seal -> crystallize -> OPEG -> receipt
                                                             request: { text, examples | crystal, skill?, policy? }; exit 1 when blocked

  --key <hex>        Ed25519 public key allowed to have signed (repeatable). Without it an intact
                     receipt is reported as integrity_only and the exit code is 1.
  --allow-unpinned   Accept any signer (1.x behaviour; demos and migration only).
  sva-gate judge <jev-envelope.json>               Evaluate SVA-JEV/1 epistemic judge gate
  sva-gate self-test                               Run built-in 3-layer end-to-end verification check
`;

// --key <hex> (repeatable): the Ed25519 key(s) allowed to have signed. --allow-unpinned: accept any signer (1.x behaviour).
function trustFlags(argv) {
  const args = [], keys = [];
  let allowUnpinned = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--key') keys.push(argv[++i]);
    else if (argv[i] === '--allow-unpinned') allowUnpinned = true;
    else args.push(argv[i]);
  }
  return { args, trust: { expectedPublicKeys: keys.length ? keys : null, allowUnpinned } };
}

function readJsonArg(arg) {
  if (!arg) throw new Error('Missing JSON argument or file path');
  if (fs.existsSync(arg) && fs.statSync(arg).isFile()) {
    return JSON.parse(fs.readFileSync(arg, 'utf8'));
  }
  return JSON.parse(arg);
}

const [cmd, ...rest] = process.argv.slice(2);

if (cmd === '-h' || cmd === '--help' || (!cmd && process.stdin.isTTY)) {
  console.log(USAGE);
  process.exit(0);
}

if (!cmd || cmd === 'mcp') {
  startStdioMcpServer();
} else if (cmd === 'seal') {
  const text = rest.join(' ');
  const findings = detect(text);
  const session = new SealSession();
  const sealed = session.apply(text, findings);
  console.log(JSON.stringify({ sealed, findingsCount: findings.length, audit: session.audit(sealed), injection: scanInjection(text) }, null, 2));
} else if (cmd === 'stream-demo') {
  const chunks = ['Key sk-', 'ant-api03-abcdefghijklmnop1234567890 SSN 123-', '45-6789 mail elena@', 'northstar.org ok.'];
  const sg = new StreamSealGuard();
  const sealed = chunks.map((c) => sg.push(c)).join('') + sg.flush();
  console.log(JSON.stringify({ chunks, sealed, audit: sg.session.audit(sealed) }, null, 2));
} else if (cmd === 'mint') {
  const rSan = readJsonArg(rest[0]);
  const res = mintSvaEr1({ rSan });
  console.log(JSON.stringify(res, null, 2));
} else if (cmd === 'verify') {
  const { args: pos, trust } = trustFlags(rest);
  const receipt = readJsonArg(pos[0]);
  let deliverable = null;
  if (pos[1]) {
    deliverable = fs.existsSync(pos[1]) ? fs.readFileSync(pos[1], 'utf8') : pos[1];
  }
  const res = verifyAnyReceipt(receipt, { deliverable, ...trust });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'gate') {
  const { args: pos, trust } = trustFlags(rest);
  const env = readJsonArg(pos[0]);
  const res = evaluateOpeg1(env, trust);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'extract') {
  const { args: pos, trust } = trustFlags(rest);
  const req = readJsonArg(pos[0]);
  const res = crystalExtract({ ...req, expectedPublicKeys: trust.expectedPublicKeys ?? undefined });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'judge') {
  const env = readJsonArg(rest[0]);
  const res = evaluateSvaJev1(env);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'self-test') {
  // 1. Layer 1 + 2: Mint SVA-ER/1 + OPEG/1, verify pass, verify tamper block
  const minted = mintSvaEr1({ agencyName: 'sva-gate-selftest', missionId: 'ms_selftest', rSan: { answer: 42, unit: 'ms' } });
  const pin = { expectedPublicKeys: [minted.publicKeyHex] };
  const rOk = verifyAnyReceipt(minted.receipt, { deliverable: minted.deliverable, ...pin });
  const gOk = evaluateOpeg1(minted.opegEnvelope, pin);
  const badEnv = structuredClone(minted.opegEnvelope);
  badEnv.sanitizer.rSan.answer = 999;
  const gBad = evaluateOpeg1(badEnv, pin);

  // 2. Layer 2: StreamSealGuard cross-token secret sealing
  const sg = new StreamSealGuard();
  const sOut = ['Token sk-', 'ant-api03-abcdefghijklmnop1234567890 done'].map((c) => sg.push(c)).join('') + sg.flush();
  const sClean = sg.session.audit(sOut).clean && !sOut.includes('sk-ant-api03');

  // 3. Layer 3: SVA-JEV/1 calibrated judge + planted fake + zero-LLM new_terms block
  const jPass = evaluateSvaJev1({
    spec: 'sva-jev/1', semantics: JEV_SEMANTICS, mode: 'calibration',
    answered: 36, total: 36, right: 33, realFound: 12, realTotal: 12,
  });
  const jBlock = evaluateSvaJev1({
    spec: 'sva-jev/1', semantics: JEV_SEMANTICS, mode: 'claim_trace',
    ledgerTexts: ['[stage 1] Enforce 80% quorum via verify_run.'],
    briefText: 'Enforce 80% quorum with 9999 retries via invented_helper_v2.',
    plantedFakes: [{ id: 'fake-1', verdict: 'unsupported' }],
  });

  // 4. Skill Crystallizer zero-LLM binder check
  const skill = {
    name: 'sequential_discount',
    params: {
      type: 'object',
      properties: {
        price: { type: 'number', description: 'original price' },
        d1: { type: 'number', description: 'first discount as decimal fraction' },
        d2: { type: 'number', description: 'second discount as decimal fraction' },
      },
    },
  };
  const pos = [
    { task: 'A $100 jacket is 20% off, then an extra 10% off. What is the final price?', input: { price: 100, d1: 0.2, d2: 0.1 } },
    { task: 'A $80 pair of shoes is 15% off, then an extra 20% off. What is the final price?', input: { price: 80, d1: 0.15, d2: 0.2 } },
    { task: 'A $150 backpack is 30% off, then an extra 5% off. What is the final price?', input: { price: 150, d1: 0.3, d2: 0.05 } },
  ];
  const neg = [{ task: 'A $200 desk is 20% off, then 8% sales tax is added. What is the final price?' }];
  const { spec } = induce(pos, neg, skill);
  const looRows = leaveOneOut(pos, neg, skill);
  const loo = { passed: looRows.filter((r) => r.ok).length, total: looRows.length, ok: looRows.every((r) => r.ok) };
  const bound = spec ? applySpec(spec, 'A $240 coat is 25% off, then an extra 10% off. What is the final price?') : null;
  const trapNovel = novelWording(pos, 'A $200 shoe is 10% off, then 8% sales tax is added. What is the final price?');
  const trapBlocked = !applySpec(spec, 'A $200 shoe is 10% off, then 8% sales tax is added. What is the final price?') || trapNovel.length > 0;

  const ok = Boolean(
    rOk.ok && gOk.ok && !gBad.ok && sClean && jPass.ok && !jBlock.ok && loo.ok && bound?.price === 240 && trapBlocked
  );
  console.log(JSON.stringify({
    ok,
    layers: {
      receiptAndOpeg: { verified: rOk.ok, gatePass: gOk.ok, tamperBlocked: !gBad.ok },
      streamPrivacyMembrane: { clean: sClean, sealedPreview: sOut },
      epistemicJudge: { calibrationPass: jPass.ok, inventedTermsBlocked: !jBlock.ok, newTerms: jBlock.newTerms },
      skillCrystallizer: { leaveOneOut: loo, boundPrice: bound?.price ?? null, taxTrapRejected: trapBlocked },
    },
  }, null, 2));
  process.exit(ok ? 0 : 1);
} else {
  console.error(`Unknown command: ${cmd}\n\n${USAGE}`);
  process.exit(1);
}
