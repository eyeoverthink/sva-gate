"""Zero-dependency Python 3.10+ stdlib SVA-JEV/1 Calibrated Epistemic Judge verifier.

Matches `specs/SVA-JEV-1.md` and `@eyeoverthink/sva-gate` (Node.js) bit-for-bit on all 4 profiles:
- calibration (Wilson 95% CI > 2/3, answered >= 30, recall >= 0.90)
- vote (independent JEV consensus >= 80%, >= 2 voters, author self-vote excluded)
- quote_check (verbatim >= 12-char normalized substring enforcement)
- claim_trace (planted-fake trap gate + zero-LLM deterministic new_terms scanner)
"""
from __future__ import annotations

import math
import re

JEV_SEMANTICS = "stability-signal-not-correctness"
JEV_CHOICES = frozenset({"decide", "noise", "settled"})
MIN_CALIBRATION_SAMPLES = 30
CALIBRATION_BASELINE = 2.0 / 3.0
MIN_RECALL = 0.9
VOTE_THRESHOLD = 0.8
MIN_INDEPENDENT_VOTERS = 2
MIN_QUOTE_CHARS = 12

_NUM_RE = re.compile(r"\b\d+(?:\.\d+)*\b")
_IDENT_RE = re.compile(r"\b(?:[A-Za-z]+_[A-Za-z0-9_]+|[a-z]+[A-Z][A-Za-z0-9]*)\b")
_MD_RE = re.compile(r"[*_`#>]")


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def wilson_lower_95(right: int, total: int, z: float = 1.96) -> float:
    if not _is_int(total) or total < 1 or not _is_int(right) or right < 0 or right > total:
        return 0.0
    p = right / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p)) / total + (z * z) / (4.0 * total * total))) / denom
    return max(0.0, center - margin)


def flat_text(text: str) -> str:
    if not isinstance(text, str):
        return ""
    s = _MD_RE.sub("", text)
    s = (
        s.replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2013", "-")
        .replace("\u2014", "-")
    )
    return " ".join(s.split()).lower()


def extract_factual_terms(text: str) -> set[str]:
    out: set[str] = set()
    if not isinstance(text, str):
        return out
    for m in _NUM_RE.finditer(text):
        tok = m.group(0)
        if len(tok) >= 2 or "." in tok:
            out.add(tok.lower())
    for m in _IDENT_RE.finditer(text):
        out.add(m.group(0).lower())
    return out


def evaluate_sva_jev1(doc: dict) -> dict:
    def fail(reason: str, **extra) -> dict:
        return {"ok": False, "mode": doc.get("mode", "unknown") if isinstance(doc, dict) else "unknown", "reason": reason, **extra}

    if not isinstance(doc, dict):
        return fail("not an object")
    if doc.get("spec") != "sva-jev/1":
        return fail("invalid spec (expected sva-jev/1)")
    if doc.get("semantics") != JEV_SEMANTICS:
        return fail("missing required semantics: stability-signal-not-correctness")

    mode = doc.get("mode")
    if mode == "calibration":
        answered = doc.get("answered")
        total = doc.get("total")
        right = doc.get("right")
        real_found = doc.get("realFound")
        real_total = doc.get("realTotal")
        if not all(_is_int(x) for x in (answered, total, right, real_found, real_total)):
            return fail("non-integer calibration counts")
        if total < 1 or answered < 0 or answered > total or right < 0 or right > answered:
            return fail("invalid answered/total/right bounds")
        if real_total < 1 or real_found < 0 or real_found > real_total:
            return fail("invalid realFound/realTotal bounds")
        low = wilson_lower_95(right, total)
        found = real_found / real_total
        accuracy = right / total
        standing = "calibrated" if (answered >= MIN_CALIBRATION_SAMPLES and low > CALIBRATION_BASELINE and found >= MIN_RECALL) else "uncalibrated"
        if standing != "calibrated":
            return fail(
                "candidate failed Wilson-CI/recall calibration gate",
                standing=standing,
                accuracy=round(accuracy, 4),
                wilsonLow95=round(low, 4),
                found=round(found, 4),
            )
        return {
            "ok": True,
            "mode": "calibration",
            "standing": standing,
            "accuracy": round(accuracy, 4),
            "wilsonLow95": round(low, 4),
            "found": round(found, 4),
        }

    if mode == "vote":
        author = doc.get("author")
        ballots = doc.get("ballots")
        declared = doc.get("declaredDecision")
        if not isinstance(author, str) or not author:
            return fail("missing author identity")
        if not isinstance(ballots, dict):
            return fail("missing ballots map")
        if declared not in ("settled", "escalate_human"):
            return fail("declaredDecision must be settled or escalate_human")
        excluded_author = False
        clear_count = human_count = valid_count = 0
        for voter, choice in ballots.items():
            if voter == author:
                excluded_author = True
                continue
            if choice not in JEV_CHOICES:
                continue
            valid_count += 1
            if choice == "decide":
                human_count += 1
            else:
                clear_count += 1
        computed = "settled" if (valid_count >= MIN_INDEPENDENT_VOTERS and (clear_count / valid_count) >= VOTE_THRESHOLD) else "escalate_human"
        if declared != computed:
            return fail(
                f"declaredDecision={declared} violates JEV rule (computed={computed})",
                excludedAuthor=excluded_author,
                validCount=valid_count,
                clearCount=clear_count,
                humanCount=human_count,
                computedDecision=computed,
            )
        return {
            "ok": True,
            "mode": "vote",
            "excludedAuthor": excluded_author,
            "validCount": valid_count,
            "clearCount": clear_count,
            "humanCount": human_count,
            "computedDecision": computed,
            "semantics": JEV_SEMANTICS,
        }

    if mode == "quote_check":
        document = doc.get("document")
        verdicts = doc.get("verdicts")
        declared_met = doc.get("declaredMetCount")
        if not isinstance(document, str) or not isinstance(verdicts, list) or not verdicts:
            return fail("missing document or verdicts array")
        if not _is_int(declared_met) or declared_met < 0:
            return fail("invalid declaredMetCount")
        plain = flat_text(document)
        accepted = 0
        rejected = 0
        rejected_ids = []
        for v in verdicts:
            if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"] or not isinstance(v.get("met"), bool):
                return fail("malformed verdict entry")
            if v["met"]:
                q = flat_text(v.get("quote", ""))
                if len(q) >= MIN_QUOTE_CHARS and q in plain:
                    accepted += 1
                else:
                    rejected += 1
                    rejected_ids.append(v["id"])
        if rejected > 0:
            return fail("unverified or short quote rejected mechanically", acceptedMet=accepted, rejectedQuotes=rejected, rejectedIds=rejected_ids)
        if accepted != declared_met:
            return fail(f"declaredMetCount={declared_met} != acceptedMet={accepted}", acceptedMet=accepted, rejectedQuotes=0)
        return {"ok": True, "mode": "quote_check", "acceptedMet": accepted, "rejectedQuotes": 0, "totalItems": len(verdicts)}

    if mode == "claim_trace":
        ledger_texts = doc.get("ledgerTexts")
        brief_text = doc.get("briefText")
        planted_fakes = doc.get("plantedFakes")
        allow_new_terms = bool(doc.get("allowNewTerms", False))
        if not isinstance(ledger_texts, list) or not ledger_texts or not all(isinstance(s, str) for s in ledger_texts):
            return fail("missing ledgerTexts array")
        if not isinstance(brief_text, str):
            return fail("missing briefText")
        if not isinstance(planted_fakes, list) or not planted_fakes:
            return fail("missing plantedFakes control array")
        false_supported = 0
        missed_ids = []
        for f in planted_fakes:
            if not isinstance(f, dict) or not isinstance(f.get("id"), str) or f.get("verdict") not in ("supported", "unsupported", "contradicted"):
                return fail("malformed plantedFake entry")
            if f["verdict"] == "supported":
                false_supported += 1
                missed_ids.append(f["id"])
        ledger_terms: set[str] = set()
        for lt in ledger_texts:
            ledger_terms.update(extract_factual_terms(lt))
        new_terms = sorted(extract_factual_terms(brief_text) - ledger_terms)
        if false_supported > 0:
            return fail("judge marked planted fake claim as supported", plantedTotal=len(planted_fakes), falseSupported=false_supported, missedFakeIds=missed_ids, newTerms=new_terms)
        if not allow_new_terms and new_terms:
            return fail("deterministic new_terms scanner found invented terms absent from ledger", plantedTotal=len(planted_fakes), falseSupported=0, newTerms=new_terms)
        return {
            "ok": True,
            "mode": "claim_trace",
            "plantedTotal": len(planted_fakes),
            "plantedCaught": len(planted_fakes),
            "falseSupported": 0,
            "newTerms": new_terms,
        }

    return fail(f"unsupported mode: {mode}")
