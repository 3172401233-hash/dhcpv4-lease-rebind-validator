from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .acceptance import main as acceptance_main, run_acceptance, summary
from .scenario import build_incident_script, run_incident_scenario, run_safe_script


def _load_script(path: str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and data.get("scenario") == "relay-switch-incident":
        return build_incident_script()
    if isinstance(data, dict) and "bootstrap" in data and "events" in data:
        return data
    if isinstance(data, list):
        script = build_incident_script()
        script["events"] = data
        return script
    raise ValueError("unsupported replay script; expected bootstrap/events or scenario descriptor")


def _validate_file(path: str, strict: bool) -> int:
    script = _load_script(path)
    authority, outcomes = run_safe_script(script)
    violations = authority.audit_invariants()
    result = {
        "script": path,
        "events": len(script["events"]),
        "outcome_codes": {},
        "violations": violations,
        "memory_within_caps": all(item["within_caps"] for item in authority.memory_report()),
        "passed": not violations and all(item["within_caps"] for item in authority.memory_report()),
    }
    for outcome in outcomes:
        result["outcome_codes"][outcome.code] = result["outcome_codes"].get(outcome.code, 0) + 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if strict and not result["passed"]:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dhcp_lease_rebind_validator")
    subparsers = parser.add_subparsers(dest="command")

    acceptance_parser = subparsers.add_parser("acceptance", help="run full or quick acceptance")
    acceptance_parser.add_argument("--output", default="artifacts/dhcp-lease-rebind-acceptance.json")
    acceptance_parser.add_argument("--quick", action="store_true")
    acceptance_parser.add_argument("--strict", action="store_true")

    demo_parser = subparsers.add_parser("demo", help="print a compact deterministic demo report")
    demo_parser.add_argument("--quick", action="store_true", default=True)

    validate_parser = subparsers.add_parser("validate", help="replay a JSON script")
    validate_parser.add_argument("path")
    validate_parser.add_argument("--strict", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "acceptance":
        return acceptance_main([
            "--output", args.output,
            *(["--quick"] if args.quick else []),
            *(["--strict"] if args.strict else []),
        ])
    if args.command == "demo":
        report = run_acceptance(quick=args.quick)
        print(json.dumps(summary(report), ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1
    if args.command == "validate":
        return _validate_file(args.path, args.strict)
    parser.print_help()
    return 2
