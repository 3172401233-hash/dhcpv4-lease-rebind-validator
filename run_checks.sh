#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== syntax/compile =="
python3 -m compileall -q dhcp_lease_rebind_validator tests

echo "== unit tests =="
python3 -m unittest discover -s tests -p 'test_*.py' -v

echo "== example script replay =="
python3 -m dhcp_lease_rebind_validator validate examples/relay-switch-incident.json --strict

echo "== quick acceptance =="
mkdir -p artifacts
python3 run_acceptance.py --quick --output artifacts/acceptance-quick.json
python3 -m dhcp_lease_rebind_validator demo --quick > artifacts/demo-report.json

echo "== full acceptance =="
python3 run_acceptance.py --output artifacts/dhcp-lease-rebind-acceptance.json --strict

echo "== artifact gates =="
python3 - <<'PY'
import json
from pathlib import Path

root = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd()
for name in ("artifacts/acceptance-quick.json", "artifacts/dhcp-lease-rebind-acceptance.json"):
    report = json.loads((root / name).read_text(encoding="utf-8"))
    if not report.get("passed"):
        raise SystemExit(f"{name} is not passing")
    failed = [check for check in report["check_details"] if not check["passed"]]
    if failed:
        raise SystemExit(f"{name} has failed checks: {[item['check_id'] for item in failed]}")
    gates = report["gates"]
    if gates["normal_renewal_success_rate"] < 0.999:
        raise SystemExit(f"{name} renewal SLO failed")
    if gates["duplicate_allocations"] != 0 or gates["reproducible_address_conflicts"] != 0:
        raise SystemExit(f"{name} duplicate/conflict gate failed")
    if gates["handoff_duration_ms"] > gates["handoff_budget_ms"]:
        raise SystemExit(f"{name} handoff budget failed")
    if not report["incident"]["naive_negative_control"]["reproduced"]:
        raise SystemExit(f"{name} negative control did not reproduce")
    memory = report["campaign"]["memory"] + report["incident"]["safe"]["memory"]
    if any(not item["within_caps"] for item in memory):
        raise SystemExit(f"{name} memory cap violation")
    print(
        f"{name}: pass={report['passed']} checks={sum(report['checks'].values())}/{len(report['checks'])} "
        f"renewal={gates['normal_renewal_success_rate']:.6f} "
        f"count={gates['normal_renewal_count']} handoff={gates['handoff_duration_ms']}ms "
        f"naive_codes={len(gates['naive_fault_codes'])}"
    )

demo = json.loads((root / "artifacts/demo-report.json").read_text(encoding="utf-8"))
if not demo.get("passed"):
    raise SystemExit("artifacts/demo-report.json is not passing")
print(f"artifacts/demo-report.json: checks={demo['checks_passed']}/{demo['checks_total']}")
PY

echo "run_checks.sh passed"
