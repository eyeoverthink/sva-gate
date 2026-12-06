// Browser-pure Privacy Membrane core extracted directly from src/guard/membrane.js (zero Node imports).
// Runs identically in Node.js and modern browsers with zero dependencies.

const OPEN = '⟦', CLOSE = '⟧';

function luhn(digits) {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const DETECTORS = [
  ['SECRET', /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g],
  ['SECRET', /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}\b|\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b|\bgh[pousr]_[A-Za-z0-9_]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{8,}\b|\bhf_[A-Za-z0-9]{8,}\b|\bAIza[0-9A-Za-z_-]{16,}\b|\bxox[abprs]-[A-Za-z0-9-]{8,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{12,20}\b/g],
  // Bearer credentials: only the token after the scheme is sealed. Bounded whitespace keeps it linear.
  ['SECRET', /(?<=\bBearer[ \t]{1,4})[A-Za-z0-9._~+/=-]{16,}/g],
  ['SECRET', /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g],
  // Bounded look-behind whitespace ({0,8}) keeps this linear on long whitespace runs; the value may contain quotes
  // (ab"cd1234) and ends before an optional closing quote.
  ['SECRET', /(?<=\b(?:password|passwd|passcode|pin|secret|api[_-]?key|token)\s{0,8}(?:is|[:=])\s{0,8}["']?)(?!["'])[^\s,;]{4,}?(?=["']?(?:[\s,;]|$))/gi],
  ['URL', /\bhttps?:\/\/[^\s<>"')]+[?&](?:token|key|sig|signature|auth|access_token|password)=[^\s<>"')]+/gi],
  // RFC 5321 length limits (64 local, 253 domain) bound each attempt, so "a." x 50k is linear, not quadratic.
  ['EMAIL', /\b[A-Za-z0-9_.%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g],
  ['IBAN', /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/g],
  ['CARD', /\b(?:\d[ -]?){12,18}\d\b/g],
  ['SSN', /\b\d{3}-\d{2}-\d{4}\b/g],
  ['DOB', /(?<=\b(?:DOB|date\s+of\s+birth|born(?:\s+on)?)\s{0,6}[:=]?\s{0,6})(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi],
  ['MRN', /(?<=\b(?:MRN|medical\s+record(?:\s+(?:no\.?|number|#|id))?)\s{0,6}[:=#]?\s{0,6})[A-Z0-9][A-Z0-9-]{3,24}\b/gi],
  ['ID', /(?<=\b(?:account|acct|routing|patient|customer|member|policy|case|invoice)\s{0,8}(?:no\.?|number|#|id)?\s{0,8}[:#]?\s{0,8})\d[\d -]{3,22}\d\b/gi],
  ['ID', /\b[A-Z]{2,5}-\d{5,}\b/g],
  ['PHONE', /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\b\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}\b/g],
  ['IP', /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g],
  ['PERSON', /\b(?:Dr|Mr|Mrs|Ms|Mx|Prof|Sr|Sra|Herr|Frau)\.?\s+[A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+){0,2}/g],
  ['ADDRESS', /\b\d{1,6}\s+(?:[A-Z][a-z]+\s+){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Way|Court|Ct|Place|Pl|Terrace|Parkway|Pkwy|Highway|Hwy)\b\.?(?:,\s*[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*)?/g],
];

const VALIDATE = {
  CARD: (v) => { const d = v.replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && luhn(d); },
  PHONE: (v) => { const d = v.replace(/\D/g, ''); return d.length >= 10 && d.length <= 15; },
  IBAN: (v) => v.replace(/\s/g, '').length >= 15,
};

export function detect(text, { terms = [] } = {}) {
  const s = String(text ?? '');
  const spans = [];
  for (const [type, re] of DETECTORS) {
    re.lastIndex = 0;
    for (const m of s.matchAll(re)) {
      let value = m[0].trim();
      if (type === 'SECRET' || type === 'URL' || type === 'EMAIL') {
        let endIdx = value.length;
        while (endIdx > 0 && '.,;:!?)'.includes(value[endIdx - 1])) endIdx--;
        value = value.slice(0, endIdx);
      }
      if (!value || (VALIDATE[type] && !VALIDATE[type](value))) continue;
      const start = m.index + m[0].indexOf(value);
      spans.push({ start, end: start + value.length, type, value });
    }
  }
  for (const term of terms) {
    const t = String(term || '').trim();
    if (t.length < 2) continue;
    const re = new RegExp(`(?<![\\p{L}\\p{N}])${t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{N}])`, 'giu');
    for (const m of s.matchAll(re)) spans.push({ start: m.index, end: m.index + m[0].length, type: 'TERM', value: m[0] });
  }
  spans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const out = [];
  for (const sp of spans) {
    const last = out.at(-1);
    if (last && sp.start < last.end) {
      if (sp.end - sp.start > last.end - last.start) out[out.length - 1] = sp;
      continue;
    }
    out.push(sp);
  }
  return out;
}

const digitsOnly = (v) => v.replace(/\D/g, '');
const squeezeDigits = (s) => s.replace(/(?<=\d)[\s.\-()]+(?=\d)/g, '');
// Independent fail-closed egress check for high-confidence secret prefixes (catches truncated/test tokens even if bypassed).
const RESIDUAL_SECRET_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk|pk|rk)-[A-Za-z0-9_-]{10,}\b|\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b|\bgh[pousr]_[A-Za-z0-9_]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{8,}\b|\bhf_[A-Za-z0-9]{10,}\b|\bAIza[0-9A-Za-z_-]{12,}\b|\bxox[abpr]-[A-Za-z0-9-]{8,}\b|\bAKIA[0-9A-Z]{10,}\b/;

export class SealSession {
  constructor() { this.byValue = new Map(); this.byPlaceholder = new Map(); this.counts = {}; }

  placeholder(type, value) {
    // Only e-mail addresses are case-insensitive. Secrets, IDs and names that differ in case are different
    // values and must get different placeholders (sk-ABCD... and sk-abcd... used to share one).
    const key = type === 'EMAIL' ? `${type}:${value.toLowerCase()}` : `${type}:${value}`;
    if (this.byValue.has(key)) return this.byValue.get(key);
    this.counts[type] = (this.counts[type] || 0) + 1;
    const ph = `${OPEN}${type}_${this.counts[type]}${CLOSE}`;
    this.byValue.set(key, ph);
    this.byPlaceholder.set(ph, { type, value });
    return ph;
  }

  apply(text, spans) {
    let out = '', i = 0;
    for (const sp of spans) { out += text.slice(i, sp.start) + this.placeholder(sp.type, sp.value); i = sp.end; }
    return out + text.slice(i);
  }

  get size() { return this.byPlaceholder.size; }
  values() { return [...this.byPlaceholder.values()]; }

  /**
   * Put the real values back.
   *
   * Default (lenient) mode restores every form that names a placeholder issued by THIS session:
   * the exact ⟦EMAIL_1⟧, mangled forms such as [EMAIL_1], [[EMAIL_1]], «EMAIL_1», <EMAIL_1>, and the bare word
   * EMAIL_1. That is what makes a model's slightly-mangled reply round-trip, and it is also a risk: a model (or
   * text it copied from an attacker) that writes "EMAIL_1" anywhere receives the real address. Placeholders that
   * were never issued in this session (EMAIL_9) are never touched in either mode.
   *
   * `strict: true` restores only the exact ⟦TYPE_n⟧ tokens this session issued. Use it for any text a model wrote
   * that will be shown to someone other than the person whose data was sealed.
   *
   * Replacement is a single pass: a restored value is never rewritten again, even if it contains text that looks
   * like another placeholder (PHONE_1@corp.example).
   */
  unseal(text, { json = false, strict = false } = {}) {
    const s = String(text ?? '');
    if (this.byPlaceholder.size === 0) return s;
    const ids = new Map();
    for (const [ph, entry] of this.byPlaceholder) ids.set(ph.slice(OPEN.length, -CLOSE.length), entry);
    const alt = [...ids.keys()].sort((a, b) => b.length - a.length).join('|');
    const re = strict
      ? new RegExp(`${OPEN}(${alt})${CLOSE}`, 'g')
      : new RegExp(`(?:${OPEN}|\\[\\[?|«|<)?\\b(${alt})\\b(?:${CLOSE}|\\]\\]?|»|>)?`, 'g');
    return s.replace(re, (_m, id) => {
      const { value } = ids.get(id);
      return json ? JSON.stringify(value).slice(1, -1) : value;
    });
  }

  audit(payload) {
    const p = String(payload ?? '');
    const lower = p.toLowerCase();
    const squeezed = squeezeDigits(p);
    const leaks = [];
    for (const { type, value } of this.values()) {
      if (lower.includes(value.toLowerCase())) { leaks.push(type); continue; }
      const d = digitsOnly(value);
      if (d.length >= 7 && (squeezed.includes(d) || (d.length > 10 && squeezed.includes(d.slice(-10))))) leaks.push(type);
    }
    if (RESIDUAL_SECRET_RE.test(p)) leaks.push('SECRET');
    return { clean: leaks.length === 0, leaks };
  }
}

export class MembraneLeak extends Error {
  constructor(leaks, message = null) {
    super(message || `membrane blocked egress: ${leaks.length} sensitive value(s) would have left the machine (${[...new Set(leaks)].join(', ')})`);
    this.leaks = leaks;
  }
}

export const MEMBRANE_NOTE = `Some values in this conversation were replaced by placeholders such as ${OPEN}EMAIL_1${CLOSE} or ${OPEN}PERSON_2${CLOSE} to protect privacy. Treat each placeholder as the real value it stands for, keep placeholders EXACTLY as written (same brackets, type and number) wherever the value belongs in your answer, and never try to guess what they hide.`;
