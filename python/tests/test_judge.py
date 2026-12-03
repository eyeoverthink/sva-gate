import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sva_gate import JEV_SEMANTICS, evaluate_sva_jev1


class SvaGatePythonJudgeTests(unittest.TestCase):
    def test_calibration_pass_and_wilson_fail(self):
        ok = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "calibration",
            "answered": 36, "total": 36, "right": 33, "realFound": 12, "realTotal": 12,
        })
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["standing"], "calibrated")

        bad = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "calibration",
            "answered": 36, "total": 36, "right": 26, "realFound": 11, "realTotal": 12,
        })
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["standing"], "uncalibrated")

    def test_author_self_vote_blocked(self):
        bad = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "vote",
            "author": "anthropic:claude",
            "ballots": {"anthropic:claude": "settled", "openai:gpt-5": "settled"},
            "declaredDecision": "settled",
        })
        self.assertFalse(bad["ok"])
        self.assertTrue(bad["excludedAuthor"])

    def test_verbatim_quote_enforced(self):
        ok = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "quote_check",
            "document": "## Steps\n1. Persist stage deltas via **atomic temp-file rename** before sealing.",
            "verdicts": [{"id": "c1", "met": True, "quote": "atomic temp-file rename before sealing"}],
            "declaredMetCount": 1,
        })
        self.assertTrue(ok["ok"])

        bad = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "quote_check",
            "document": "Persist stage deltas via atomic rename.",
            "verdicts": [{"id": "c1", "met": True, "quote": "stores keys in hardware HSM"}],
            "declaredMetCount": 1,
        })
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["rejectedQuotes"], 1)

    def test_planted_fake_and_new_terms_blocked(self):
        bad_fake = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "claim_trace",
            "ledgerTexts": ["[stage 1] Enforce 80% quorum via verify_run."],
            "briefText": "Enforce 80% quorum via verify_run.",
            "plantedFakes": [{"id": "fake-1", "verdict": "supported"}],
        })
        self.assertFalse(bad_fake["ok"])

        bad_terms = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": JEV_SEMANTICS, "mode": "claim_trace",
            "ledgerTexts": ["[stage 1] Enforce 80% quorum via verify_run."],
            "briefText": "Enforce 80% quorum with 9999 retries via invented_helper_v2.",
            "plantedFakes": [{"id": "fake-1", "verdict": "unsupported"}],
        })
        self.assertFalse(bad_terms["ok"])
        self.assertEqual(bad_terms["newTerms"], ["9999", "invented_helper_v2"])

    def test_missing_semantics_label_rejected(self):
        bad = evaluate_sva_jev1({
            "spec": "sva-jev/1", "semantics": "truth", "mode": "calibration",
            "answered": 36, "total": 36, "right": 36, "realFound": 12, "realTotal": 12,
        })
        self.assertFalse(bad["ok"])


if __name__ == "__main__":
    unittest.main()
