import unittest
from device_evidence_gate import evaluate, REQUIRED

class DeviceEvidenceTests(unittest.TestCase):
    def report(self):
        return {"source_sha": "a" * 40, "ci_run_id": 1, "artifact_id": 2,
                "cases": [{"id": x, "status": "PASS"} for x in sorted(REQUIRED)]}

    def test_complete_is_not_release_approval(self):
        result = evaluate(self.report())
        self.assertTrue(result["record_complete"])
        self.assertFalse(result["evidence_authenticated"])
        self.assertFalse(result["release_approved"])

    def test_missing_case(self):
        r = self.report()
        r["cases"].pop()
        self.assertEqual(evaluate(r)["outstanding"], ["T10"])

    def test_legacy_record_cannot_pass_transport_gate(self):
        r = self.report()
        r["cases"] = [c for c in r["cases"] if not c["id"].startswith("T")]
        result = evaluate(r)
        self.assertFalse(result["record_complete"])
        self.assertEqual(result["outstanding"], [f"T{i:02}" for i in range(1, 11)])

    def test_each_transport_case_required(self):
        self.assertEqual(len(REQUIRED), 34)
        for i in range(1, 11):
            target = f"T{i:02}"
            r = self.report()
            next(c for c in r["cases"] if c["id"] == target)["status"] = "BLOCKED"
            self.assertEqual(evaluate(r)["outstanding"], [target])

    def test_nonpassing(self):
        for status in ("FAIL", "BLOCKED", "NOT_RUN"):
            r = self.report()
            r["cases"][0]["status"] = status
            self.assertFalse(evaluate(r)["record_complete"])

    def test_duplicate(self):
        r = self.report()
        r["cases"][-1] = r["cases"][0]
        with self.assertRaises(ValueError):
            evaluate(r)

    def test_unknown_case(self):
        r = self.report()
        r["cases"][0]["id"] = "A99"
        with self.assertRaises(ValueError):
            evaluate(r)

    def test_no_extra_fields(self):
        r = self.report()
        r["cases"][0]["notes"] = "unexpected"
        with self.assertRaises(ValueError):
            evaluate(r)

    def test_invalid_identity(self):
        for field, val in (("source_sha", "bad"), ("artifact_id", True), ("ci_run_id", 0)):
            r = self.report()
            r[field] = val
            with self.assertRaises(ValueError):
                evaluate(r)
