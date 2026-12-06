// Zero-dependency Streaming Token Guard for LLM NDJSON / text streams.
// Prevents credentials and PII split across arbitrary token boundaries (e.g. "sk-" + "ant-..." or "123-" + "45-6789")
// from leaking mid-stream before sealing/redaction triggers.
// Ported from StreamCanaryInterceptor's cross-token tail-prefix buffering design.
// 1.4.0: the whole trailing token is always held (not only known prefixes), cuts never fall inside a detected
// value, PEM bodies and multi-word values (titled names, addresses, IBANs, "password is ...") are held, and
// already-emitted context feeds look-behind detectors.
import { detect, SealSession } from './membrane-core.js';

export const SECRET_PREFIXES = [
  'sk-ant-',
  'sk-proj-',
  'sk_live_',
  'sk_test_',
  'pk_live_',
  'pk_test_',
  'rk_live_',
  'rk_test_',
  'sk-',
  'AIza',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'github_pat_',
  'hf_',
  'AKIA',
  'xoxb-',
  'xoxp-',
  'Bearer ',
  '-----BEGIN ',
];

const MAX_PREFIX_LEN = Math.max(...SECRET_PREFIXES.map((p) => p.length));

// Already-emitted raw text kept so that look-behind detectors ("password is <value>", "account no 12345",
// "Bearer <token>") still see their keyword when the value arrives in a later chunk. It is never emitted again.
const CONTEXT_CHARS = 64;

// Tail patterns for detectors whose matches contain whitespace, so a "hold the last word" rule is not enough.
const MULTIWORD_TAILS = [
  // A titled name in progress: "Dr", "Dr.", "Dr. Elena", "Dr. Elena Ruiz" (PERSON allows up to three names).
  /\b(?:Dr|Mr|Mrs|Ms|Mx|Prof|Sr|Sra|Herr|Frau)\.?(?:\s{1,4}[A-Z][a-z'’-]*){0,3}\s{0,4}$/,
  // A street address in progress: "12", "12 Main", "12 Main Street".
  /\b\d{1,6}(?:\s{1,4}[A-Z][a-z]*){0,5}\s{0,4}$/,
  // An IBAN written in groups of four.
  /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{1,4}){0,8}\s?$/,
  // A keyword whose value is detected by look-behind, still waiting for the value.
  /\b(?:password|passwd|passcode|pin|secret|api[_-]?key|token|account|acct|patient|customer|member|policy|case|invoice|Bearer)\b[^\n]{0,24}$/i,
];

// Returns how many trailing characters of `text` must be held back because they could still become (part of)
// a secret or PII value once more text arrives.
export function tailHoldLength(text) {
  if (!text) return 0;
  let hold = 0;

  // 1. Partial match against any known secret prefix (e.g. trailing "sk-" or "ghp")
  const maxCheck = Math.min(text.length, MAX_PREFIX_LEN);
  for (const pfx of SECRET_PREFIXES) {
    for (let len = 1; len <= Math.min(pfx.length, maxCheck); len++) {
      if (text.endsWith(pfx.slice(0, len))) hold = Math.max(hold, len);
    }
  }

  // 2. Active secret prefix still accumulating token chars right up to the end of the chunk
  for (const pfx of SECRET_PREFIXES) {
    const idx = text.lastIndexOf(pfx);
    if (idx !== -1) {
      const tail = text.slice(idx);
      if (/^[A-Za-z0-9_\-./+=: ]+$/.test(tail) && tail.length < 256) {
        hold = Math.max(hold, tail.length);
      }
    }
  }

  // 3. Partial trailing digit/separator run (could become SSN 123-45-6789, phone, or card number)
  const digitTail = text.match(/[+\d][\d\s.\-()]{0,22}$/);
  if (digitTail) hold = Math.max(hold, digitTail[0].length);

  // 4. The whole trailing run of non-whitespace characters, however long and even when it is the whole text.
  //    Every single-token detector (email, JWT, API key, URL with a token, card, SSN) can only match a run that
  //    has ended, so the run in progress is always held. (1.3.0 capped this at 32 characters and skipped it when
  //    the run was the whole buffer, so a fragment that arrived as its own chunk was emitted at once.)
  let wsIdx = text.length;
  while (wsIdx > 0 && !/\s/.test(text[wsIdx - 1])) wsIdx--;
  hold = Math.max(hold, text.length - wsIdx);

  // 5. A PEM block that has begun but not ended (its body contains newlines, so rule 4 cannot cover it).
  const begin = text.lastIndexOf('-----BEGIN ');
  if (begin !== -1 && !/-----END [A-Z0-9 ]+-----/.test(text.slice(begin))) hold = Math.max(hold, text.length - begin);

  // 6. Detectors whose matches span whitespace.
  for (const re of MULTIWORD_TAILS) {
    const m = text.match(re);
    if (m) hold = Math.max(hold, m[0].length);
  }

  return Math.min(hold, text.length);
}

export class StreamSealGuard {
  constructor({ session = null, mode = 'seal', maxBuffer = 4096 } = {}) {
    this.session = session || new SealSession();
    this.mode = mode; // 'seal' (typed placeholders) | 'redact' ([REDACTED:<TYPE>])
    this.maxBuffer = maxBuffer;
    this.buffer = '';
    this.context = '';
    this.chunksProcessed = 0;
    this.sealsApplied = 0;
    this.alerts = [];
  }

  // Spans of `text`, detected with the already-emitted context in front so look-behind detectors work.
  // Coordinates are relative to `text`; a span that began in the context is clipped to start at 0.
  _spans(text) {
    const ctx = this.context;
    const spans = [];
    for (const sp of detect(ctx + text)) {
      const end = sp.end - ctx.length;
      if (end <= 0) continue;
      const start = Math.max(0, sp.start - ctx.length);
      spans.push({ start, end, type: sp.type, value: text.slice(start, end) });
    }
    return spans;
  }

  _seal(text, spans) {
    if (!text) return '';
    const inside = spans.filter((sp) => sp.end <= text.length);
    if (inside.length === 0) return text;
    this.sealsApplied += inside.length;
    this.alerts.push({
      chunkIndex: this.chunksProcessed,
      types: [...new Set(inside.map((s) => s.type))],
      count: inside.length,
    });
    if (this.mode === 'redact') {
      let out = '';
      let pos = 0;
      for (const sp of inside) {
        out += text.slice(pos, sp.start) + `[REDACTED:${sp.type}]`;
        pos = sp.end;
      }
      return out + text.slice(pos);
    }
    return this.session.apply(text, inside);
  }

  _emit(raw, spans) {
    const out = this._seal(raw, spans);
    this.context = (this.context + raw).slice(-CONTEXT_CHARS);
    return out;
  }

  // Kept for callers that used it in 1.3.0: seal a self-contained piece of text.
  _sealWindow(text) { return this._seal(text, text ? this._spans(text) : []); }

  // Feed one streaming token/chunk; returns the safe-to-emit prefix while holding any boundary-split candidate.
  push(chunk) {
    this.chunksProcessed++;
    const combined = this.buffer + String(chunk ?? '');
    if (!combined) return '';

    const spans = this._spans(combined);
    let cut = combined.length - tailHoldLength(combined);

    // Never cut inside a detected value, and never emit a value that ends in the trailing whitespace: it may
    // still grow ("Dr. Elena " + "Ruiz", "415 555 " + "0100"). Repeat until the cut is stable.
    for (let moved = true; moved;) {
      moved = false;
      for (const sp of spans) {
        const straddles = sp.start < cut && sp.end > cut;
        const growing = sp.start < cut && combined.slice(sp.end).trim() === '';
        if (straddles || growing) { cut = sp.start; moved = true; }
      }
    }

    // Bounded memory: never hold more than maxBuffer characters; the oldest part is sealed and emitted.
    if (combined.length - cut > this.maxBuffer) cut = combined.length - this.maxBuffer;

    this.buffer = combined.slice(cut);
    return this._emit(combined.slice(0, cut), spans);
  }

  // Flush remaining buffered tail at end-of-stream.
  flush() {
    const rest = this.buffer;
    this.buffer = '';
    if (!rest) return '';
    return this._emit(rest, this._spans(rest));
  }

  // Process one Ollama-style NDJSON line (supports both /api/generate `.response` and /api/chat `.message.content`).
  processNdjsonLine(line) {
    const parsed = JSON.parse(line);
    if (parsed.response !== undefined) {
      parsed.response = this.push(parsed.response);
      if (parsed.done === true) parsed.response += this.flush();
      return parsed;
    }
    if (parsed.message?.content !== undefined) {
      parsed.message.content = this.push(parsed.message.content);
      if (parsed.done === true) parsed.message.content += this.flush();
      return parsed;
    }
    if (parsed.done === true && this.buffer) {
      parsed.flushedTail = this.flush();
    }
    return parsed;
  }

  // Async generator wrapper for any chunked UTF-8 / string NDJSON stream.
  async *interceptNdjson(readableStream) {
    let lineBuf = '';
    const dec = new TextDecoder();
    for await (const chunk of readableStream) {
      lineBuf += typeof chunk === 'string' ? chunk : dec.decode(chunk, { stream: true });
      const lines = lineBuf.split('\n');
      lineBuf = lines.pop() || '';
      for (const line of lines) {
        if (line.trim()) yield this.processNdjsonLine(line);
      }
    }
    if (lineBuf.trim()) yield this.processNdjsonLine(lineBuf);
    const tail = this.flush();
    if (tail) yield { response: tail, done: true };
  }

  getStats() {
    return {
      chunksProcessed: this.chunksProcessed,
      sealsApplied: this.sealsApplied,
      withheld: { ...this.session.counts },
      alerts: this.alerts.slice(),
    };
  }
}
