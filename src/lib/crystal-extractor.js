// Crystal Extractor: one zero-LLM tool that chains seal -> crystallize -> OPEG -> receipt.
//
//   1. SEAL         the raw document goes through the EMA/1 membrane (detect + SealSession + egress audit + injection scan).
//                   Everything after this step only ever sees the sealed text, so a secret cannot reach a crystal or a field.
//   2. CRYSTALLIZE  a deterministic extraction crystal (VSC/1 binder spec + the wording it was verified on) is induced from
//                   sealed examples with leave-one-out verification, or reused from a cache / a crystal the caller passes
//                   back. Reuse costs no model call at all: extraction is applySpec on the sealed text.
//   3. OPEG         the extracted fields are checked against the policy (required fields, ranges, egress audit); the result
//                   is packed into an OPEG/1 S4_COMMIT envelope and evaluated fail-closed with evaluateOpeg1.
//   4. RECEIPT      an SVA-ER/1 receipt is minted over R_san (sealed-input hash, crystal id and hash, OPEG verdict, output
//                   hash) and verified straight away. A blocked extraction is receipted too, with its reasons.
//
// Honest limits: the binder extracts NUMBERS (currency, percent, plain, with units) from templated, single-paragraph
// documents. Names and other free text are not extracted, and a document whose wording the examples never used is refused.

import { canonical, sha256Hex, mintSvaEr1, verifyAnyReceipt, evaluateOpeg1, keypairFromSeedHex, generateEd25519Keypair } from '../receipt.js';
import { detect, SealSession, scanInjection, auditSealedOutput } from '../membrane.js';
import { induce, leaveOneOut, explainApply, wordingOf, modifierWords, compileSpec } from './binder-induction.js';

export const CRYSTAL_SPEC = 'sva-crystal/1';
export const EXTRACT_SPEC = 'sva-crystal-extract/1';

const now = () => performance.now();
const ms = (t0) => Math.round((now() - t0) * 1e4) / 1e4;
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const plain = (v) => JSON.parse(JSON.stringify(v));

/** Step 1. Seal one document exactly like sva_seal_text does in single mode. Never throws on odd input. */
export function sealForExtraction(text) {
  const raw = String(text ?? '');
  const findings = detect(raw);
  const session = new SealSession();
  const sealedText = session.apply(raw, findings);
  const a = session.audit(sealedText);
  const canary = auditSealedOutput(sealedText);
  const leaks = [...new Set([...(a.leaks || []), ...(canary.leaks || [])])];
  const audit = { clean: leaks.length === 0, leaks };
  const injection = scanInjection(raw);
  const verdict = !audit.clean ? 'BLOCK' : (injection.suspicious ? 'QUARANTINE' : 'ALLOW');
  return { ok: verdict === 'ALLOW', verdict, sealedText, redactions: findings.length, audit, injection };
}

function validateExamples(examples) {
  if (!Array.isArray(examples) || examples.length < 2) throw new Error('crystal induction needs at least 2 examples ({ task, input })');
  return examples.map((e, i) => {
    const task = e?.task ?? e?.text;
    const input = e?.input ?? e?.params ?? e?.fields;
    if (typeof task !== 'string' || !task) throw new Error('example ' + i + ' needs a task string');
    if (!isObj(input) || !Object.keys(input).length) throw new Error('example ' + i + ' needs a non-empty input object');
    for (const [k, v] of Object.entries(input)) {
      if (!(isNum(v) || (Array.isArray(v) && v.length > 0 && v.every(isNum)))) throw new Error('example ' + i + ' field ' + k + ' must be a finite number or an array of numbers');
    }
    return { task, input };
  });
}

function skillOf(skill) {
  const raw = isObj(skill) ? skill : {};
  const properties = raw.params?.properties || raw.properties || {};
  return { name: typeof raw.name === 'string' && raw.name ? raw.name : 'extraction', skill: { params: { properties } } };
}

const crystalBody = (c) => { const { crystalId, crystalSha256, ...body } = c; return body; };

function sealCrystal(body) {
  const sha = sha256Hex(canonical(body));
  return { ...body, crystalSha256: sha, crystalId: 'crystal-' + sha.slice(0, 16) };
}

/** Is this crystal intact and well formed? A crystal is data from outside; its id must match its content. */
export function verifyCrystal(crystal) {
  const bad = (reason) => ({ ok: false, reason });
  if (!isObj(crystal) || crystal.spec !== CRYSTAL_SPEC) return bad('not a ' + CRYSTAL_SPEC + ' crystal');
  const v = crystal.vsc;
  if (!isObj(v) || !Array.isArray(v.shapes) || !isObj(v.params) || !Array.isArray(v.blockWords) || !Array.isArray(crystal.knownWording) || !Array.isArray(crystal.fields)) return bad('malformed crystal');
  const sha = sha256Hex(canonical(crystalBody(crystal)));
  if (sha !== crystal.crystalSha256 || crystal.crystalId !== 'crystal-' + sha.slice(0, 16)) return bad('crystal id or hash does not match its content');
  return { ok: true, reason: null };
}

/**
 * Step 2a. Induce a crystal from examples. Examples and negatives are sealed first, so secrets in them cannot become
 * block words, wording or anything else in the crystal. Fails closed: an example that does not seal ALLOW, a failed
 * induction, or any failed leave-one-out example returns { ok: false, error }.
 */
export function induceCrystal({ examples, negatives = [], skill } = {}) {
  const pos0 = validateExamples(examples);
  const sk = skillOf(skill);
  let redactions = 0;
  const pos = [];
  for (const e of pos0) {
    const s = sealForExtraction(e.task);
    if (!s.ok) return { ok: false, crystal: null, error: 'example did not seal clean (' + s.verdict + ')', leaveOneOut: null, redactions };
    redactions += s.redactions;
    pos.push({ task: s.sealedText, input: e.input });
  }
  const neg = [];
  for (const n of Array.isArray(negatives) ? negatives : []) {
    const t = typeof n === 'string' ? n : (n?.task ?? n?.text);
    if (typeof t !== 'string') continue;
    const s = sealForExtraction(t);
    if (!s.ok) return { ok: false, crystal: null, error: 'negative did not seal clean (' + s.verdict + ')', leaveOneOut: null, redactions };
    redactions += s.redactions;
    neg.push({ task: s.sealedText });
  }
  const induced = induce(pos, neg, sk.skill);
  if (!induced.spec) return { ok: false, crystal: null, error: induced.error || 'induction failed', leaveOneOut: null, redactions };
  const rows = leaveOneOut(pos, neg, sk.skill);
  const loo = { passed: rows.filter((r) => r.ok).length, total: rows.length };
  loo.ok = loo.total > 0 && loo.passed === loo.total;
  if (!loo.ok) return { ok: false, crystal: null, error: 'leave-one-out failed (' + loo.passed + '/' + loo.total + ')', leaveOneOut: loo, redactions };
  const vsc = plain(induced.spec);
  const kinds = vsc.contextBlock?.kinds || [];
  const body = {
    spec: CRYSTAL_SPEC,
    skill: sk.name,
    fields: Object.keys(vsc.params).sort(),
    vsc,
    knownWording: [...new Set(pos.flatMap((e) => wordingOf(e.task, kinds)))].sort(),
    examples: pos.length,
    leaveOneOut: loo,
    binderSha256: sha256Hex(compileSpec(vsc)),
  };
  return { ok: true, crystal: sealCrystal(body), error: null, leaveOneOut: loo, redactions };
}

/** Step 2b. Apply a crystal to ALREADY SEALED text. Deterministic; calls no model. */
export function applyCrystal(crystal, sealedText) {
  const v = verifyCrystal(crystal);
  if (!v.ok) return { fields: null, refused: 'crystal', detail: v.reason };
  let r;
  try { r = explainApply(crystal.vsc, sealedText); } catch (e) { return { fields: null, refused: 'crystal', detail: 'spec not applicable: ' + e.message }; }
  if (!r.input) return { fields: null, refused: r.refused, detail: r.detail };
  const known = new Set(crystal.knownWording);
  const mods = new Set(crystal.vsc.modifiers || []);
  const novel = [
    ...wordingOf(sealedText, crystal.vsc.contextBlock?.kinds || []).filter((w) => !known.has(w)),
    ...modifierWords(sealedText).filter((w) => !mods.has(w)).map((w) => w + ' (quantity or negation)'),
  ];
  if (novel.length) return { fields: null, refused: 'novel-wording', detail: novel };
  return { fields: r.input, refused: null, detail: null };
}

/** Step 3a. Deterministic policy over the extraction output. Returns { ok, violations: string[] }. */
export function evaluateExtractionPolicy({ fields, expectedFields = [], policy = {} } = {}) {
  const violations = [];
  const p = isObj(policy) ? policy : {};
  if (!isObj(fields)) return { ok: false, violations: ['output:no_fields'] };
  const required = Array.isArray(p.required) ? p.required : expectedFields;
  for (const k of required) if (!(k in fields)) violations.push('policy:missing:' + k);
  const flat = (v) => (Array.isArray(v) ? v : [v]);
  for (const [k, v] of Object.entries(fields)) if (!flat(v).every(isNum)) violations.push('policy:non_finite:' + k);
  for (const [k, r] of Object.entries(isObj(p.ranges) ? p.ranges : {})) {
    if (!(k in fields)) continue;
    for (const x of flat(fields[k])) {
      if (!isNum(x)) continue;
      if ((isNum(r?.min) && x < r.min) || (isNum(r?.max) && x > r.max)) { violations.push('policy:range:' + k); break; }
    }
  }
  for (const k of Array.isArray(p.integers) ? p.integers : []) {
    if (k in fields && !flat(fields[k]).every((x) => Number.isInteger(x))) violations.push('policy:integer:' + k);
  }
  const egress = auditSealedOutput(JSON.stringify(fields));
  if (!egress.clean || detect(JSON.stringify(fields)).length) violations.push('output:secret_leak');
  return { ok: violations.length === 0, violations };
}

const LRU_MAX = 256;
const keyOf = (o) => sha256Hex(canonical(o)); // internal cache key only, never returned or receipted

/** Stateful extractor: caches crystals, shares one signing key, counts reuse. Zero model calls by construction. */
export class CrystalExtractor {
  constructor({ seedHex = null, keypair = null, agencyName = 'sva-gate-crystal-extractor', maxCrystals = LRU_MAX, clockStatus = 'unattested' } = {}) {
    this.keypair = keypair || (seedHex ? keypairFromSeedHex(seedHex) : generateEd25519Keypair());
    this.agencyName = agencyName;
    this.clockStatus = clockStatus;
    this.maxCrystals = maxCrystals;
    this.byId = new Map();
    this.byInduction = new Map();
    this.stats = { extractions: 0, hits: 0, misses: 0, inductions: 0, inductionFailures: 0, passed: 0, blocked: 0, llmTokens: 0 };
  }

  get publicKeyHex() { return this.keypair.publicKeyHex; }

  _remember(crystal, inductionKey = null) {
    this.byId.delete(crystal.crystalId);
    this.byId.set(crystal.crystalId, crystal);
    if (inductionKey) this.byInduction.set(inductionKey, crystal.crystalId);
    while (this.byId.size > this.maxCrystals) this.byId.delete(this.byId.keys().next().value);
  }

  getCrystal(crystalId) {
    const c = this.byId.get(crystalId);
    if (c) { this.byId.delete(crystalId); this.byId.set(crystalId, c); }
    return c || null;
  }

  /** Induce (or fetch from cache) a crystal. */
  induce({ examples, negatives = [], skill } = {}) {
    const key = keyOf({ examples, negatives, skill: skillOf(skill) });
    const cachedId = this.byInduction.get(key);
    const cached = cachedId ? this.getCrystal(cachedId) : null;
    if (cached) return { ok: true, crystal: cached, error: null, leaveOneOut: cached.leaveOneOut, redactions: 0, cached: true };
    const out = induceCrystal({ examples, negatives, skill });
    if (out.ok) { this.stats.inductions++; this._remember(out.crystal, key); } else this.stats.inductionFailures++;
    return { ...out, cached: false };
  }

  /** Run the whole pipeline on one document. */
  extract(text, opts = {}) {
    const T = {};
    const t0 = now();
    this.stats.extractions++;
    const reasons = [];
    let stage = null;
    let fields = null;
    let crystal = null;
    let source = null;
    let induction = { ran: false, leaveOneOut: null, error: null };
    const policy = isObj(opts.policy) ? opts.policy : {};

    // 1. seal
    let t = now();
    const seal = sealForExtraction(text);
    T.sealMs = ms(t);
    const sealedSha = sha256Hex(seal.sealedText);
    const sealBlocked = seal.verdict === 'BLOCK' || (seal.verdict === 'QUARANTINE' && policy.allowQuarantine !== true);
    if (sealBlocked) { stage = 'seal'; reasons.push('seal:' + seal.verdict); }

    // 2. crystallize / extract
    t = now();
    if (!stage) {
      if (isObj(opts.crystal)) {
        const v = verifyCrystal(opts.crystal);
        if (v.ok) { crystal = opts.crystal; source = 'provided'; if (!this.byId.has(crystal.crystalId)) this._remember(crystal); }
        else { stage = 'crystallize'; reasons.push('crystal:invalid:' + v.reason); }
      } else if (typeof opts.crystalId === 'string') {
        crystal = this.getCrystal(opts.crystalId);
        if (crystal) source = 'cache'; else { stage = 'crystallize'; reasons.push('crystal:unknown_id'); }
      } else if (opts.examples !== undefined) {
        const ind = this.induce({ examples: opts.examples, negatives: opts.negatives, skill: opts.skill });
        induction = { ran: !ind.cached, leaveOneOut: ind.leaveOneOut, error: ind.error };
        if (ind.ok) { crystal = ind.crystal; source = ind.cached ? 'cache' : 'induced'; }
        else { stage = 'crystallize'; reasons.push('crystal:induction_failed:' + ind.error); }
      } else { stage = 'crystallize'; reasons.push('crystal:none_supplied'); }
    }
    if (crystal) {
      if (source === 'induced') this.stats.misses++; else this.stats.hits++;
      const r = applyCrystal(crystal, seal.sealedText);
      if (r.fields) fields = r.fields;
      else { stage = 'extract'; reasons.push('extract:refused:' + r.refused + (r.detail ? ':' + JSON.stringify(r.detail) : '')); }
    }
    T.crystalMs = ms(t);

    // 3. OPEG: policy over the output, then the OPEG/1 envelope itself
    t = now();
    const pol = fields ? { ...evaluateExtractionPolicy({ fields, expectedFields: crystal.fields, policy }), evaluated: true } : { ok: false, evaluated: false, violations: [] };
    if (fields && !pol.ok) { stage = 'policy'; reasons.push(...pol.violations); }
    const verdict = reasons.length === 0 ? 'pass' : 'blocked';
    const attemptedSha = fields ? sha256Hex(canonical(fields)) : null;
    const rSan = {
      spec: EXTRACT_SPEC,
      verdict,
      stage,
      reasons,
      seal: { verdict: seal.verdict, redactions: seal.redactions, injectionSuspicious: seal.injection.suspicious },
      sealedInputSha256: sealedSha,
      crystalId: crystal?.crystalId ?? null,
      crystalSha256: crystal?.crystalSha256 ?? null,
      binderSha256: crystal?.binderSha256 ?? null,
      reused: source !== null && source !== 'induced',
      fields: verdict === 'pass' ? fields : null,
      outputSha256: verdict === 'pass' ? attemptedSha : null,
      attemptedOutputSha256: verdict === 'pass' ? null : attemptedSha,
      policy: { ok: pol.ok, evaluated: pol.evaluated, violations: pol.violations },
      llmTokens: 0,
    };
    T.opegMs = ms(t);

    // 4. receipt (mint) + OPEG evaluation of the minted envelope + verification
    t = now();
    const minted = mintSvaEr1({
      rSan,
      missionId: opts.missionId,
      agencyName: opts.agencyName || this.agencyName,
      clockStatus: opts.clockStatus || this.clockStatus,
      keypair: opts.keypair || (opts.seedHex ? keypairFromSeedHex(opts.seedHex) : this.keypair),
      issuedAt: opts.issuedAt,
      events: [
        { kind: 'crystal.seal', data: { verdict: seal.verdict, redactions: seal.redactions, sealedInputSha256: sealedSha } },
        { kind: 'crystal.extract', data: { crystalId: rSan.crystalId, reused: rSan.reused, outputSha256: attemptedSha } },
        { kind: 'crystal.opeg', data: { verdict, stage, violations: reasons.length } },
      ],
    });
    // A blocked extraction is still receipted. Its envelope is marked BLOCKED so evaluateOpeg1 itself fails closed on it.
    const envelope = verdict === 'pass' ? minted.opegEnvelope : { ...minted.opegEnvelope, sanitizer: { ...minted.opegEnvelope.sanitizer, status: 'BLOCKED' } };
    const callerPins = Array.isArray(opts.expectedPublicKeys) && opts.expectedPublicKeys.length ? opts.expectedPublicKeys : null;
    const pin = callerPins || [minted.publicKeyHex];
    const gate = evaluateOpeg1(envelope, { expectedPublicKeys: pin });
    T.receiptMs = ms(t);
    t = now();
    const verification = verifyCrystalExtraction({
      receipt: minted.receipt, deliverable: minted.deliverable, expectedPublicKeys: pin,
      sealedText: seal.audit.clean ? seal.sealedText : undefined, crystal: crystal || undefined,
      fields: verdict === 'pass' ? fields : undefined,
    });
    verification.pinnedTo = callerPins ? 'caller-key' : 'minter-key';
    T.verifyMs = ms(t);

    const ok = verdict === 'pass' && gate.ok === true && gate.gate === 'pass' && verification.ok === true;
    if (ok) this.stats.passed++; else this.stats.blocked++;
    T.totalMs = ms(t0);
    return {
      ok,
      status: ok ? 'extracted' : 'blocked',
      stage: ok ? null : (stage || (verdict === 'pass' ? 'receipt' : null)),
      reasons,
      fields: ok ? fields : null,
      llmTokens: 0,
      sealed: { verdict: seal.verdict, ok: seal.ok, redactions: seal.redactions, audit: seal.audit, injection: seal.injection, sealedText: seal.audit.clean ? seal.sealedText : null, sealedInputSha256: sealedSha },
      crystal: crystal || null,
      crystalId: crystal?.crystalId ?? null,
      crystalSource: source,
      reused: rSan.reused,
      induction,
      opeg: { gate: gate.gate, ok: gate.ok, reason: verdict === 'pass' ? (gate.reason ?? 'pass') : reasons.join('; '), envelopeReason: gate.reason ?? null, policy: pol, receiptFormat: gate.receiptFormat },
      receipt: minted.receipt,
      deliverable: minted.deliverable,
      opegEnvelope: envelope,
      publicKeyHex: minted.publicKeyHex,
      fxId: minted.fxId,
      verification,
      timings: T,
    };
  }

  extractMany(texts, opts = {}) { return (Array.isArray(texts) ? texts : []).map((t) => this.extract(t, opts)); }
}

/**
 * Verify a crystal-extraction receipt: SVA-ER/1 signature + deliverable digest against pinned keys, then that R_san binds
 * what you hold: the sealed input (sealedText), the crystal, and the released fields. Without expectedPublicKeys an intact
 * receipt is integrity_only and ok is false.
 */
export function verifyCrystalExtraction({ receipt, deliverable, expectedPublicKeys = null, allowUnpinned = false, sealedText, crystal, fields } = {}) {
  const base = verifyAnyReceipt(receipt, { deliverable: deliverable ?? null, expectedPublicKeys, allowUnpinned });
  const out = { ok: false, outcome: base.outcome, trust: base.trust, receipt: base, bindings: {}, reason: base.reason ?? null };
  if (!base.ok) return out;
  let rSan;
  try { rSan = JSON.parse(deliverable); } catch { return { ...out, outcome: 'verification_failed', reason: 'deliverable is not JSON' }; }
  if (!isObj(rSan) || rSan.spec !== EXTRACT_SPEC) return { ...out, outcome: 'verification_failed', reason: 'deliverable is not a ' + EXTRACT_SPEC + ' payload' };
  const b = {};
  if (sealedText !== undefined) b.sealedInput = sha256Hex(sealedText) === rSan.sealedInputSha256;
  if (crystal !== undefined) {
    const v = verifyCrystal(crystal);
    b.crystal = v.ok && crystal.crystalId === rSan.crystalId && crystal.crystalSha256 === rSan.crystalSha256;
  }
  if (fields !== undefined) b.output = rSan.outputSha256 !== null && sha256Hex(canonical(fields)) === rSan.outputSha256 && canonical(fields) === canonical(rSan.fields);
  const failed = Object.entries(b).filter(([, v]) => v !== true).map(([k]) => k);
  const result = { ...out, bindings: b, verdict: rSan.verdict, ok: failed.length === 0 };
  if (failed.length) { result.outcome = 'verification_failed'; result.reason = 'binding mismatch: ' + failed.join(', '); }
  return result;
}

/** One-shot pipeline (fresh extractor, so a crystal is induced every call unless one is passed in). */
export function crystalExtract({ text, seedHex = null, keypair = null, agencyName, ...opts } = {}) {
  if (typeof text !== 'string') throw new Error('crystalExtract requires text (string)');
  return new CrystalExtractor({ seedHex, keypair, agencyName }).extract(text, opts);
}
