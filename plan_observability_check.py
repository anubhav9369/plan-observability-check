#!/usr/bin/env python3
"""Check that no step of an inspectable agent plan runs silent.

A plan a human approved is only trustworthy if its execution can be
reconstructed afterwards: every step should log its start, success and
failure, risky steps need a trace, an audit record and a failure alert,
secrets must never be logged unredacted, and long steps need a heartbeat
so a hang is visible instead of silent.

Usage: python3 plan_observability_check.py <plan.json> [--json]
Exit codes: 0 OBSERVABLE, 1 REVIEW (warnings only), 2 BLIND, 3 usage/IO.
"""
import json
import sys

SECRET_WORDS = ("password", "passwd", "token", "api_key", "apikey",
                "secret", "authorization", "credential", "private_key")
REQUIRED_LOGS = ("start", "success", "failure")
HIGH_RISK = ("high", "critical")


def _is_secret(field):
    f = str(field).lower()
    return any(w in f for w in SECRET_WORDS)


def check(plan):
    """Return (verdict, blockers, warnings)."""
    blockers, warnings = [], []
    if not isinstance(plan, dict):
        return "BLIND", ["plan is not a JSON object"], []
    if not plan.get("plan_id"):
        warnings.append("plan has no plan_id to correlate logs against")
    if not plan.get("correlation_id"):
        warnings.append("plan has no correlation_id; step logs cannot be joined")

    obs = plan.get("observability") or {}
    if obs.get("log_format") != "json":
        warnings.append("log_format is not 'json'; free-text logs are hard to audit")
    retention = obs.get("retention_days")
    if retention is None:
        warnings.append("no retention_days set for execution logs")
    elif not isinstance(retention, (int, float)) or retention <= 0:
        blockers.append(f"retention_days {retention!r} is not a positive number")
    elif retention > 365:
        warnings.append(f"retention_days {retention} keeps logs over a year; "
                        "check that is intended")
    sample = obs.get("trace_sample_rate", 1.0)
    if not isinstance(sample, (int, float)) or not 0 <= sample <= 1:
        blockers.append(f"trace_sample_rate {sample!r} is outside [0, 1]")
        sample = 1.0
    redact = {str(x).lower() for x in (obs.get("redact_fields") or [])}

    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        return "BLIND", blockers + ["plan has no steps"], warnings

    seen = set()
    for step in steps:
        sid = step.get("id") or "<unnamed>"
        if sid in seen:
            blockers.append(f"duplicate step id '{sid}'; logs would be ambiguous")
        seen.add(sid)
        risky = step.get("risk") in HIGH_RISK or bool(step.get("irreversible"))
        so = step.get("observability")
        if not isinstance(so, dict):
            blockers.append(f"step '{sid}' has no observability block (silent step)")
            continue
        logs = {str(x).lower() for x in (so.get("logs") or [])}
        for needed in REQUIRED_LOGS:
            if needed not in logs:
                blockers.append(f"step '{sid}' does not log '{needed}'")
        if risky and not so.get("trace"):
            blockers.append(f"risky step '{sid}' has no trace")
        if risky and not so.get("audit"):
            blockers.append(f"risky step '{sid}' writes no audit record")
        if risky and not so.get("alert_on_failure"):
            blockers.append(f"risky step '{sid}' does not alert on failure")
        if risky and sample < 1:
            blockers.append(f"trace_sample_rate {sample} may drop the trace of "
                            f"risky step '{sid}'")
        if not so.get("metrics"):
            (blockers if risky else warnings).append(
                f"step '{sid}' emits no metrics")
        for field in so.get("log_fields") or []:
            if _is_secret(field) and str(field).lower() not in redact:
                blockers.append(f"step '{sid}' logs secret-looking field "
                                f"'{field}' without redaction")
        expected = step.get("expected_seconds")
        if isinstance(expected, (int, float)) and expected > 300:
            heartbeat = so.get("heartbeat_seconds")
            if not heartbeat:
                blockers.append(f"long step '{sid}' ({expected}s) has no "
                                "heartbeat; a hang would be silent")
            elif heartbeat >= expected:
                warnings.append(f"step '{sid}' heartbeat ({heartbeat}s) is not "
                                f"shorter than its expected duration ({expected}s)")

    verdict = "BLIND" if blockers else ("REVIEW" if warnings else "OBSERVABLE")
    return verdict, blockers, warnings


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    if len(args) != 1:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 3
    try:
        with open(args[0], encoding="utf-8") as fh:
            plan = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read plan: {exc}", file=sys.stderr)
        return 3
    verdict, blockers, warnings = check(plan)
    if "--json" in argv:
        print(json.dumps({"verdict": verdict, "blockers": blockers,
                          "warnings": warnings}, indent=2))
    else:
        print(verdict)
        for b in blockers:
            print(f"  BLOCK: {b}")
        for w in warnings:
            print(f"  warn:  {w}")
    return {"OBSERVABLE": 0, "REVIEW": 1, "BLIND": 2}[verdict]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
