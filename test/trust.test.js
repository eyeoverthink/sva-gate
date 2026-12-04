// 2.0 trust rules: whose signature counts, weak keys, unsigned AER-1, and RFC 6962 Merkle conformance.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mintSvaEr1, verifyAnyReceipt, evaluateOpeg1, isSmallOrderKey, generateEd25519Keypair, canonical } from '../src/index.js';

const BIN = fileURLToPath(new URL('../bin/sva-gate.js', import.meta.url));
const sha = (b) => crypto.createHash('sha256').update(b).digest();

test('a receipt minted with someone else\'s key is rejected when the caller names the trusted key', () => {
  const mine = mintSvaEr1({ rSan: { a: 1 } });
  const theirs = mintSvaEr1({ rSan: { a: 1 }, seedHex: 'ab'.repeat(32) });
  const r = verifyAnyReceipt(theirs.receipt, { deliverable: theirs.deliverable, expectedPublicKeys: [mine.publicKeyHex] });
  assert.equal(r.ok, false);
  assert.equal(r.outcome, 'untrusted_signer');
  assert.equal(evaluateOpeg1(theirs.opegEnvelope, { expectedPublicKeys: [mine.publicKeyHex] }).ok, false);
});

test('without a trusted key an intact receipt is integrity_only, and allowUnpinned is the explicit opt-out', () => {
  const m = mintSvaEr1({ rSan: { a: 1 } });
  const r = verifyAnyReceipt(m.receipt, { deliverable: m.deliverable });
  assert.equal(r.ok, false); assert.equal(r.outcome, 'integrity_only'); assert.equal(r.signer, m.publicKeyHex);
  const u = verifyAnyReceipt(m.receipt, { deliverable: m.deliverable, allowUnpinned: true });
  assert.equal(u.ok, true); assert.equal(u.trust, 'unpinned');
});

test('small-order keys are refused, even when the caller lists one as trusted', () => {
  const smallOrder = ['01' + '00'.repeat(31), '00'.repeat(32), '00'.repeat(31) + '80', 'ec' + 'ff'.repeat(30) + '7f',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa'];
  for (const k of smallOrder) assert.equal(isSmallOrderKey(k), true, k);
  for (let i = 0; i < 200; i++) assert.equal(isSmallOrderKey(generateEd25519Keypair().publicKeyHex), false);
  // A receipt "signed" with the identity point and R = identity, S = 0 — no private key involved.
  const m = mintSvaEr1({ rSan: { a: 1 } }), r = structuredClone(m.receipt), id = smallOrder[0], sig = id + '00'.repeat(32);
  r.agency.publicKey = id; r.statementSig = sig; for (const e of r.entries) { e.signer = id; e.sig = sig; }
  const v = verifyAnyReceipt(r, { deliverable: m.deliverable, expectedPublicKeys: [id], allowUnpinned: true });
  assert.equal(v.ok, false);
  assert.match(v.reason, /weak_key/);
});

function makeAer(outputs) {
  const prov = 'LOGGED BY AGENT', bytes = Buffer.from(JSON.stringify({ receipt_schema_version: '0.4', issuer_claims: { provenance_class: prov }, outputs }));
  const r = { id: crypto.randomUUID(), receipt_schema_version: '0.4', created_at: '2026-12-03T12:00:00Z', tool: { name: 'a', version: '1', scope: 'x' },
    provenance_class: prov, verification_status: 'verified', canonical_bytes: bytes.toString('base64'), output_hash: 'sha256:' + sha(bytes).toString('hex') };
  r.metadata_hash = 'sha256:' + sha(Buffer.from(canonical({ created_at: r.created_at, id: r.id, output_hash: r.output_hash, provenance_class: prov,
    receipt_schema_version: '0.4', tool: { name: 'a', scope: 'x', version: '1' } }))).toString('hex');
  return r;
}

test('an AER-1 receipt anyone can build never passes the gate, and its deliverable is checked', () => {
  const rSan = { transfer: 'approved' }, h = sha(Buffer.from(canonical(rSan))).toString('hex');
  const env = { spec: 'opeg/1', state: 'S4_COMMIT', mode: 'EXECUTE_AND_RECEIVE', receiptFormat: 'aer-1', sourcePriority: ['runtime_receipt'],
    sanitizer: { status: 'SUCCESS', rSan, rSanSha256: h }, receipt: makeAer({ rSanSha256: h }) };
  const g = evaluateOpeg1(env);
  assert.equal(g.ok, false); assert.equal(g.gate, 'integrity_only');
  const d = verifyAnyReceipt(makeAer({ x: 1 }), { deliverable: { x: 2 }, allowUnpinned: true });
  assert.equal(d.ok, false); assert.equal(d.deliverable, 'verification_failed');
  assert.equal(verifyAnyReceipt(makeAer({ x: 1 }), { deliverable: { x: 1 }, allowUnpinned: true }).deliverable, 'verified');
});

// RFC 6962 §2.1, written from the definition over raw digest bytes.
function mth(leaves) {
  if (leaves.length === 1) return sha(Buffer.concat([Buffer.from([0]), leaves[0]]));
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return sha(Buffer.concat([Buffer.from([1]), mth(leaves.slice(0, k)), mth(leaves.slice(k))]));
}

test('new receipts use a real RFC 6962 tree; receipts minted by 1.x still verify and say so', () => {
  for (let n = 0; n < 12; n++) {
    const events = Array.from({ length: n }, (_, i) => ({ kind: 'tool.call', data: { step: i } }));
    const m = mintSvaEr1({ rSan: { n }, events });
    const leaves = [...m.receipt.entries].sort((a, b) => a.seq - b.seq).map((e) => Buffer.from(e.hash, 'hex'));
    assert.equal(m.receipt.statement.merkleRoot, mth(leaves).toString('hex'), `${leaves.length} leaves`);
    assert.equal(verifyAnyReceipt(m.receipt, { expectedPublicKeys: [m.publicKeyHex] }).merkleEncoding, 'rfc6962');
  }
  const legacy = mintSvaEr1({ rSan: { a: 1 }, merkleEncoding: 'hex-text', events: [{ kind: 'x', data: {} }, { kind: 'y', data: {} }] });
  const v = verifyAnyReceipt(legacy.receipt, { deliverable: legacy.deliverable, expectedPublicKeys: [legacy.publicKeyHex] });
  assert.equal(v.ok, true); assert.equal(v.merkleEncoding, 'legacy-hex-text');
});

test('CLI: verify exits 1 without --key and 0 with the right one', () => {
  const m = mintSvaEr1({ rSan: { a: 1 } });
  const run = (...extra) => { try { execFileSync(process.execPath, [BIN, 'verify', JSON.stringify(m.receipt), m.deliverable, ...extra], { stdio: 'pipe' }); return 0; } catch (e) { return e.status; } };
  assert.equal(run(), 1);
  assert.equal(run('--key', m.publicKeyHex), 0);
  assert.equal(run('--key', generateEd25519Keypair().publicKeyHex), 1);
});
