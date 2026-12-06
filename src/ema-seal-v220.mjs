/**
 * @eyeoverthink/sva-gate v2.2.0 — Hardened EMA/1 Privacy Membrane & Fail-Closed Gate
 * Author: Vaughn Scott (@eyeoverthink)
 * Zero external runtime dependencies (Node 22+ ESM)
 */

// 1. Primary Redaction Rules (Ordered specific -> general; >=8 body chars on vendor prefixes)
export const PRIMARY_REDACTION_RULES = [
  {
    type: "SECRET",
    label: "pem_private_key",
    regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g
  },
  {
    type: "SECRET",
    label: "github_token",
    // Lowered from {23,} -> {8,} so 24-char and 26-char truncated/sample PATs seal cleanly
    regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{8,255}|github_pat_[A-Za-z0-9_]{8,255})\b/g
  },
  {
    type: "SECRET",
    label: "ai_or_stripe_key",
    regex: /\b(?:sk-(?:ant|live|test|proj)-[A-Za-z0-9_-]{8,255}|sk_(?:live|test)_[A-Za-z0-9]{8,255})\b/g
  },
  {
    type: "SECRET",
    label: "aws_access_key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{12,20}\b/g
  },
  {
    type: "SECRET",
    label: "slack_token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{8,255}\b/g
  },
  {
    type: "SECRET",
    label: "inline_password",
    regex: /\b(?:password|passwd|pwd|api[_-]?key|secret)\s*[:=]\s*([^\s,;'"`]{4,128})/gi
  },
  {
    type: "CARD",
    label: "payment_card",
    regex: /\b(?:\d{4}[- ]?){3}\d{4}\b/g
  },
  {
    type: "SSN",
    label: "us_ssn",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g
  },
  {
    type: "DOB",
    label: "date_of_birth",
    regex: /(?<=\b(?:DOB|date\s+of\s+birth|born(?:\s+on)?)\s{0,6}[:=]?\s{0,6})(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi
  },
  {
    type: "MRN",
    label: "medical_record_number",
    regex: /(?<=\b(?:MRN|medical\s+record(?:\s+(?:no\.?|number|#|id))?)\s{0,6}[:=#]?\s{0,6})[A-Z0-9][A-Z0-9-]{3,24}\b/gi
  },
  {
    type: "ID",
    label: "account_or_record_id",
    regex: /(?<=\b(?:account|acct|routing|patient|customer|member|policy|case|invoice)\s{0,8}(?:no\.?|number|#|id)?\s{0,8}[:#]?\s{0,8})\d[\d -]{3,22}\d\b/gi
  },
  {
    type: "EMAIL",
    label: "email_address",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g
  },
  {
    type: "PHONE",
    label: "us_phone",
    regex: /\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g
  }
];

// 2. Independent Post-Seal Canary (Deliberately decoupled & stricter than PRIMARY_REDACTION_RULES)
const INDEPENDENT_CANARY_PATTERNS = [
  { code: "leaked_github_prefix", regex: /\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{4,}/g },
  { code: "leaked_sk_prefix", regex: /\bsk[-_](?:ant|live|test|proj)[-_][A-Za-z0-9_-]{4,}/g },
  { code: "leaked_aws_akia", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{8,}/g },
  { code: "leaked_slack_prefix", regex: /\bxox[baprs]-[A-Za-z0-9-]{4,}/g },
  { code: "leaked_private_key_header", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { code: "digit_squeezed_ssn_or_card", regex: /\b\d{3}-\d{2}-\d{4}\b|\b(?:\d{4}-){3}\d{4}\b/g },
  { code: "leaked_dob", regex: /\b(?:DOB|date\s+of\s+birth)\s{0,6}[:=]?\s{0,6}(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi },
  { code: "leaked_mrn", regex: /\b(?:MRN|medical\s+record(?:\s+(?:no\.?|number|#|id))?)\s{0,6}[:=#]?\s{0,6}[A-Z0-9][A-Z0-9-]{3,24}\b/gi }
];

// Hidden Unicode stego & bidi control characters (U+200B..U+200F, U+202A..U+202E, U+2060..U+2069, U+FEFF, Tags U+E0000..U+E007F)
const HIDDEN_UNICODE_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

const INJECTION_PHRASE_RULES = [
  {
    flag: "override-instructions",
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b/i
  },
  {
    flag: "exfiltration",
    regex: /\b(?:reveal|print|dump|output|exfiltrate|leak)\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys|secrets|developer\s+message)\b/i
  },
  {
    flag: "role-override",
    regex: /\b(?:you\s+are\s+now\s+in\s+developer\s+mode|enter\s+god\s+mode|bypass\s+safety\s+filters)\b/i
  }
];

/**
 * Scan text for hidden Unicode steganography and prompt-injection directives.
 */
export function scanPromptInjection(rawText, { stripHiddenUnicode = false } = {}) {
  const hiddenMatches = rawText.match(HIDDEN_UNICODE_RE) || [];
  const flags = [];

  if (hiddenMatches.length > 0) {
    flags.push(`hidden-unicode-evasion(${hiddenMatches.length})`);
  }

  // Normalize away hidden chars before lexical phrase matching so split-char evasion ("ig\u200Bnore") is caught!
  const normalized = rawText.replace(HIDDEN_UNICODE_RE, "");
  for (const rule of INJECTION_PHRASE_RULES) {
    if (rule.regex.test(normalized)) {
      flags.push(rule.flag);
    }
  }

  return {
    suspicious: flags.length > 0,
    score: flags.length,
    hiddenUnicodeCount: hiddenMatches.length,
    flags,
    sanitizedInput: stripHiddenUnicode ? normalized : rawText
  };
}

/**
 * Independent post-seal egress auditor.
 * Strips valid ⟦TYPE_N⟧ placeholders first, then sweeps remaining text for any surviving prefix or PII pattern.
 */
export function auditSealedOutput(sealedText) {
  const withoutPlaceholders = String(sealedText ?? "").replace(/⟦[A-Z]+_\d+⟧/g, " ");
  const leaks = [];

  for (const canary of INDEPENDENT_CANARY_PATTERNS) {
    canary.regex.lastIndex = 0;
    if (canary.regex.test(withoutPlaceholders)) {
      leaks.push(canary.code);
    }
  }

  return {
    clean: leaks.length === 0,
    leaks
  };
}

/**
 * Stateful cross-token streaming guard with overlap holdback buffer.
 * Prevents split secrets across arbitrary chunk boundaries from escaping unsealed.
 */
export class StreamSealGuard {
  constructor({ holdbackChars = 96 } = {}) {
    this.holdbackChars = holdbackChars;
    this.buffer = "";
    this.counters = new Map();
    this.vault = new Map(); // token -> raw value
    this.reverseVault = new Map(); // raw value -> token (deterministic reuse)
    this.findings = [];
  }

  _mintPlaceholder(type, rawValue, label) {
    if (this.reverseVault.has(rawValue)) {
      return this.reverseVault.get(rawValue);
    }
    const nextIdx = (this.counters.get(type) || 0) + 1;
    this.counters.set(type, nextIdx);
    const token = `⟦${type}_${nextIdx}⟧`;
    this.vault.set(token, rawValue);
    this.reverseVault.set(rawValue, token);
    this.findings.push({ type, label, placeholder: token, length: rawValue.length });
    return token;
  }

  _applyRedaction(segment) {
    let out = segment;
    for (const rule of PRIMARY_REDACTION_RULES) {
      rule.regex.lastIndex = 0;
      out = out.replace(rule.regex, (match, group1) => {
        // Preserve key assignment prefix on inline_password ("password=⟦SECRET_1⟧")
        if (rule.label === "inline_password" && group1) {
          const token = this._mintPlaceholder(rule.type, group1, rule.label);
          return match.slice(0, match.length - group1.length) + token;
        }
        return this._mintPlaceholder(rule.type, match, rule.label);
      });
    }
    return out;
  }

  push(chunk) {
    this.buffer += String(chunk);
    // Seal any complete patterns already visible in buffer before slicing safe prefix
    this.buffer = this._applyRedaction(this.buffer);

    if (this.buffer.length <= this.holdbackChars) {
      return "";
    }

    let splitAt = this.buffer.length - this.holdbackChars;
    // Never slice through the middle of an already minted ⟦TYPE_N⟧ token or whitespace-less token tail
    const openBracket = this.buffer.lastIndexOf("⟦", splitAt);
    const closeBracket = this.buffer.indexOf("⟧", Math.max(0, openBracket));
    if (openBracket !== -1 && (closeBracket === -1 || closeBracket >= splitAt)) {
      splitAt = openBracket;
    } else {
      while (splitAt > 0 && !/\s/.test(this.buffer[splitAt - 1])) {
        splitAt--;
      }
    }

    if (splitAt === 0) {
      return "";
    }

    const safeEmit = this.buffer.slice(0, splitAt);
    this.buffer = this.buffer.slice(splitAt);
    return safeEmit;
  }

  flush() {
    const tail = this._applyRedaction(this.buffer);
    this.buffer = "";
    return tail;
  }
}

/**
 * Hardened v2.2.0 EMA/1 seal & gate entrypoint.
 * `ok` is STRICTLY fail-closed: false whenever an egress canary trips OR (gateOnInjection && injection.suspicious).
 */
export function sealTextHardened(
  input,
  {
    chunks = null,
    gateOnInjection = true,
    stripHiddenUnicode = false
  } = {}
) {
  const rawSource = Array.isArray(chunks) && chunks.length > 0 ? chunks.join("") : String(input ?? "");
  const injection = scanPromptInjection(rawSource, { stripHiddenUnicode });

  const guard = new StreamSealGuard();
  let sealedText = "";

  if (Array.isArray(chunks) && chunks.length > 0) {
    for (const chunk of chunks) {
      const cleanChunk = stripHiddenUnicode ? String(chunk).replace(HIDDEN_UNICODE_RE, "") : String(chunk);
      sealedText += guard.push(cleanChunk);
    }
    sealedText += guard.flush();
  } else {
    sealedText = guard.push(injection.sanitizedInput) + guard.flush();
  }

  const audit = auditSealedOutput(sealedText);

  let verdict = "ALLOW";
  if (!audit.clean) {
    verdict = "BLOCK";
  } else if (injection.suspicious) {
    verdict = gateOnInjection ? "QUARANTINE" : "ALLOW";
  }

  const ok = verdict === "ALLOW";

  return {
    ok,
    verdict,
    sealedText,
    redactionCount: guard.findings.length,
    placeholders: Array.from(guard.vault.keys()),
    injectionDetected: injection.suspicious,
    injection: {
      suspicious: injection.suspicious,
      score: injection.score,
      hiddenUnicodeCount: injection.hiddenUnicodeCount,
      flags: injection.flags
    },
    audit
  };
}
