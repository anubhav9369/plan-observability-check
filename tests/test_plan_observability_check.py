import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from plan_observability_check import check  # noqa: E402

BASE = {
    "plan_id": "p1", "correlation_id": "c1",
    "observability": {"log_format": "json", "retention_days": 90,
                      "trace_sample_rate": 1.0, "redact_fields": ["api_token"]},
    "steps": [{"id": "publish", "risk": "high", "irreversible": True,
               "expected_seconds": 60,
               "observability": {"logs": ["start", "success", "failure"],
                                 "trace": True, "audit": True,
                                 "alert_on_failure": True,
                                 "metrics": ["duration_ms"],
                                 "log_fields": ["release_id", "api_token"]}}],
}


def variant(mutate):
    plan = copy.deepcopy(BASE)
    mutate(plan)
    return check(plan)


class TestObservabilityCheck(unittest.TestCase):
    def test_clean_plan_is_observable(self):
        self.assertEqual(check(copy.deepcopy(BASE))[0], "OBSERVABLE")

    def test_silent_step_blocks(self):
        v, b, _ = variant(lambda p: p["steps"][0].pop("observability"))
        self.assertEqual(v, "BLIND")
        self.assertTrue(any("silent" in x for x in b))

    def test_missing_failure_log_blocks(self):
        v, b, _ = variant(lambda p: p["steps"][0]["observability"]
                          .update(logs=["start", "success"]))
        self.assertTrue(any("'failure'" in x for x in b))

    def test_risky_step_needs_trace_audit_alert(self):
        def m(p):
            p["steps"][0]["observability"].update(
                trace=False, audit=False, alert_on_failure=False)
        _, b, _ = variant(m)
        self.assertEqual(len([x for x in b if "risky step" in x]), 3)

    def test_sampling_cannot_drop_risky_trace(self):
        _, b, _ = variant(lambda p: p["observability"]
                          .update(trace_sample_rate=0.1))
        self.assertTrue(any("may drop" in x for x in b))

    def test_unredacted_secret_field_blocks(self):
        _, b, _ = variant(lambda p: p["observability"].update(redact_fields=[]))
        self.assertTrue(any("api_token" in x for x in b))

    def test_redacted_secret_field_is_fine(self):
        self.assertEqual(check(copy.deepcopy(BASE))[1], [])

    def test_long_step_without_heartbeat_blocks(self):
        _, b, _ = variant(lambda p: p["steps"][0].update(expected_seconds=1800))
        self.assertTrue(any("heartbeat" in x for x in b))

    def test_long_step_with_heartbeat_is_fine(self):
        def m(p):
            p["steps"][0]["expected_seconds"] = 1800
            p["steps"][0]["observability"]["heartbeat_seconds"] = 60
        self.assertEqual(variant(m)[0], "OBSERVABLE")

    def test_duplicate_step_id_blocks(self):
        _, b, _ = variant(lambda p: p["steps"].append(copy.deepcopy(p["steps"][0])))
        self.assertTrue(any("duplicate" in x for x in b))

    def test_invalid_sample_rate_blocks(self):
        _, b, _ = variant(lambda p: p["observability"]
                          .update(trace_sample_rate=1.5))
        self.assertTrue(any("outside [0, 1]" in x for x in b))

    def test_missing_correlation_id_only_warns(self):
        v, b, w = variant(lambda p: p.pop("correlation_id"))
        self.assertEqual((v, b), ("REVIEW", []))
        self.assertTrue(w)

    def test_empty_plan_is_blind(self):
        self.assertEqual(check({"steps": []})[0], "BLIND")

    def test_examples(self):
        here = os.path.join(os.path.dirname(__file__), "..", "examples")
        with open(os.path.join(here, "observable-plan.json")) as fh:
            self.assertEqual(check(json.load(fh))[0], "OBSERVABLE")
        with open(os.path.join(here, "blind-plan.json")) as fh:
            self.assertEqual(check(json.load(fh))[0], "BLIND")


if __name__ == "__main__":
    unittest.main()
