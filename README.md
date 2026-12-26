# plan-observability-check

Check that no step of an inspectable agent plan runs silent.

A plan a human approved is only trustworthy if its execution can be
reconstructed afterwards. This small, dependency-free checker reads a plan
JSON and verifies, before anything runs:

- every step logs its **start, success and failure** (no silent steps);
- risky or irreversible steps have a **trace, an audit record and a
  failure alert**, and trace sampling cannot drop them;
- secret-looking log fields (`token`, `api_key`, `password`, …) are
  **redacted**, never logged in the clear;
- long steps emit a **heartbeat**, so a hang is visible instead of silent;
- the plan carries a `plan_id` / `correlation_id`, structured (`json`)
  logs, a sane retention period and a valid trace sample rate;
- step ids are unique, so log lines are unambiguous.

## Usage

```bash
python3 plan_observability_check.py examples/observable-plan.json
python3 plan_observability_check.py examples/blind-plan.json --json
```

Verdicts: `OBSERVABLE` (exit 0), `REVIEW` — warnings only (exit 1),
`BLIND` — blockers found (exit 2), usage/IO error (exit 3).

## Plan shape

```json
{
  "plan_id": "deploy-42",
  "correlation_id": "req-9f3",
  "observability": {
    "log_format": "json",
    "retention_days": 90,
    "trace_sample_rate": 1.0,
    "redact_fields": ["api_token"]
  },
  "steps": [
    {
      "id": "publish",
      "risk": "high",
      "irreversible": true,
      "expected_seconds": 60,
      "observability": {
        "logs": ["start", "success", "failure"],
        "trace": true,
        "audit": true,
        "alert_on_failure": true,
        "metrics": ["duration_ms", "status"],
        "log_fields": ["release_id", "api_token"]
      }
    }
  ]
}
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Part of a series of small checks for trustworthy, human-approved agent
plans: inspectable plans, approval gates, sandboxed execution, and now
observable execution.
