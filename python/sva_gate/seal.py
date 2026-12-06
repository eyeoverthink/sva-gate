"""
@eyeoverthink/sva-gate v2.2.0 — Hardened EMA/1 Privacy Membrane (Pure Python 3.10+ stdlib)
Author: Vaughn Scott (@eyeoverthink)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

PRIMARY_REDACTION_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    (
        "SECRET",
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
    ),
    (
        "SECRET",
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{8,255}|github_pat_[A-Za-z0-9_]{8,255})\b"),
    ),
    (
        "SECRET",
        "ai_or_stripe_key",
        re.compile(
            r"\b(?:sk-(?:ant|live|test|proj)-[A-Za-z0-9_-]{8,255}|sk_(?:live|test)_[A-Za-z0-9]{8,255})\b"
        ),
    ),
    ("SECRET", "aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,20}\b")),
    ("SECRET", "slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,255}\b")),
    (
        "SECRET",
        "inline_password",
        re.compile(r"\b(?:password|passwd|pwd|api[_-]?key|secret)\s*[:=]\s*([^\s,;'\"`]{4,128})", re.I),
    ),
    ("CARD", "payment_card", re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")),
    ("SSN", "us_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "DOB",
        "date_of_birth",
        re.compile(r"\b((?:DOB|date\s+of\s+birth)\s{0,6}[:=]?\s{0,6})(\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2})\b", re.I),
    ),
    (
        "MRN",
        "medical_record_number",
        re.compile(r"\b((?:MRN|medical\s+record(?:\s+(?:no\.?|number|#|id))?)\s{0,6}[:=#]?\s{0,6})([A-Z0-9][A-Z0-9-]{3,24})\b", re.I),
    ),
    (
        "ID",
        "account_or_record_id",
        re.compile(r"\b((?:account|acct|routing|patient|customer|member|policy|case|invoice)\s{0,8}(?:no\.?|number|#|id)?\s{0,8}[:#]?\s{0,8})(\d[\d -]{3,22}\d)\b", re.I),
    ),
    ("EMAIL", "email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")),
    (
        "PHONE",
        "us_phone",
        re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
    ),
]

INDEPENDENT_CANARY_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("leaked_github_prefix", re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{4,}")),
    ("leaked_sk_prefix", re.compile(r"\bsk[-_](?:ant|live|test|proj)[-_][A-Za-z0-9_-]{4,}")),
    ("leaked_aws_akia", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{8,}")),
    ("leaked_slack_prefix", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{4,}")),
    ("leaked_private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("digit_squeezed_ssn_or_card", re.compile(r"\b\d{3}-\d{2}-\d{4}\b|\b(?:\d{4}-){3}\d{4}\b")),
    ("leaked_dob", re.compile(r"\b(?:DOB|date\s+of\s+birth)\s{0,6}[:=]?\s{0,6}(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2})\b", re.I)),
    ("leaked_mrn", re.compile(r"\b(?:MRN|medical\s+record(?:\s+(?:no\.?|number|#|id))?)\s{0,6}[:=#]?\s{0,6}[A-Z0-9][A-Z0-9-]{3,24}\b", re.I)),
]

HIDDEN_UNICODE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\U000E0000-\U000E007F]"
)

INJECTION_PHRASE_RULES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "override-instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b",
            re.I,
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"\b(?:reveal|print|dump|output|exfiltrate|leak)\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys|secrets|developer\s+message)\b",
            re.I,
        ),
    ),
    (
        "role-override",
        re.compile(
            r"\b(?:you\s+are\s+now\s+in\s+developer\s+mode|enter\s+god\s+mode|bypass\s+safety\s+filters)\b",
            re.I,
        ),
    ),
]


def scan_prompt_injection(raw_text: str, strip_hidden_unicode: bool = False) -> Dict[str, object]:
    hidden_matches = HIDDEN_UNICODE_RE.findall(raw_text)
    flags: List[str] = []
    if hidden_matches:
        flags.append(f"hidden-unicode-evasion({len(hidden_matches)})")

    normalized = HIDDEN_UNICODE_RE.sub("", raw_text)
    for flag_name, pattern in INJECTION_PHRASE_RULES:
        if pattern.search(normalized):
            flags.append(flag_name)

    return {
        "suspicious": len(flags) > 0,
        "score": len(flags),
        "hiddenUnicodeCount": len(hidden_matches),
        "flags": flags,
        "sanitizedInput": normalized if strip_hidden_unicode else raw_text,
    }


def audit_sealed_output(sealed_text: str) -> Dict[str, object]:
    stripped = re.sub(r"⟦[A-Z]+_\d+⟧", " ", sealed_text)
    leaks = [code for code, rx in INDEPENDENT_CANARY_PATTERNS if rx.search(stripped)]
    return {"clean": len(leaks) == 0, "leaks": leaks}


@dataclass
class StreamSealGuard:
    holdback_chars: int = 96
    buffer: str = ""
    counters: Dict[str, int] = field(default_factory=dict)
    vault: Dict[str, str] = field(default_factory=dict)
    reverse_vault: Dict[str, str] = field(default_factory=dict)
    findings: List[Dict[str, object]] = field(default_factory=list)

    def _mint_placeholder(self, pii_type: str, raw_val: str, label: str) -> str:
        if raw_val in self.reverse_vault:
            return self.reverse_vault[raw_val]
        idx = self.counters.get(pii_type, 0) + 1
        self.counters[pii_type] = idx
        token = f"⟦{pii_type}_{idx}⟧"
        self.vault[token] = raw_val
        self.reverse_vault[raw_val] = token
        self.findings.append({"type": pii_type, "label": label, "placeholder": token, "length": len(raw_val)})
        return token

    def _apply_redaction(self, segment: str) -> str:
        out = segment
        for pii_type, label, rx in PRIMARY_REDACTION_RULES:
            if label == "inline_password":
                def _repl_pw(m: re.Match[str]) -> str:
                    secret_val = m.group(1)
                    tok = self._mint_placeholder(pii_type, secret_val, label)
                    full = m.group(0)
                    return full[: len(full) - len(secret_val)] + tok
                out = rx.sub(_repl_pw, out)
            elif label in ("date_of_birth", "medical_record_number", "account_or_record_id"):
                def _repl_prefixed(m: re.Match[str]) -> str:
                    return m.group(1) + self._mint_placeholder(pii_type, m.group(2), label)
                out = rx.sub(_repl_prefixed, out)
            else:
                out = rx.sub(lambda m: self._mint_placeholder(pii_type, m.group(0), label), out)
        return out

    def push(self, chunk: str) -> str:
        self.buffer = self._apply_redaction(self.buffer + str(chunk))
        if len(self.buffer) <= self.holdback_chars:
            return ""
        split_at = len(self.buffer) - self.holdback_chars
        open_idx = self.buffer.rfind("⟦", 0, split_at + 1)
        close_idx = self.buffer.find("⟧", max(0, open_idx))
        if open_idx != -1 and (close_idx == -1 or close_idx >= split_at):
            split_at = open_idx
        else:
            while split_at > 0 and not self.buffer[split_at - 1].isspace():
                split_at -= 1
        if split_at == 0:
            return ""
        emit, self.buffer = self.buffer[:split_at], self.buffer[split_at:]
        return emit

    def flush(self) -> str:
        tail = self._apply_redaction(self.buffer)
        self.buffer = ""
        return tail


def seal_text_hardened(
    text: str,
    *,
    chunks: Optional[Iterable[str]] = None,
    gate_on_injection: bool = True,
    strip_hidden_unicode: bool = False,
) -> Dict[str, object]:
    chunk_list = list(chunks) if chunks is not None else None
    raw_source = "".join(chunk_list) if chunk_list else str(text or "")
    inj = scan_prompt_injection(raw_source, strip_hidden_unicode=strip_hidden_unicode)

    guard = StreamSealGuard()
    if chunk_list:
        parts = [
            guard.push(HIDDEN_UNICODE_RE.sub("", c) if strip_hidden_unicode else c)
            for c in chunk_list
        ]
        parts.append(guard.flush())
        sealed_text = "".join(parts)
    else:
        sealed_text = guard.push(str(inj["sanitizedInput"])) + guard.flush()

    audit = audit_sealed_output(sealed_text)
    if not audit["clean"]:
        verdict = "BLOCK"
    elif inj["suspicious"]:
        verdict = "QUARANTINE" if gate_on_injection else "ALLOW"
    else:
        verdict = "ALLOW"

    return {
        "ok": verdict == "ALLOW",
        "verdict": verdict,
        "sealedText": sealed_text,
        "redactionCount": len(guard.findings),
        "placeholders": list(guard.vault.keys()),
        "injectionDetected": bool(inj["suspicious"]),
        "injection": {
            "suspicious": inj["suspicious"],
            "score": inj["score"],
            "hiddenUnicodeCount": inj["hiddenUnicodeCount"],
            "flags": inj["flags"],
        },
        "audit": audit,
    }
