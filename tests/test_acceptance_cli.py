from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from dhcp_lease_rebind_validator.acceptance import run_acceptance
from dhcp_lease_rebind_validator.performance import run_renewal_campaign

ROOT = Path(__file__).resolve().parents[1]


class AcceptanceTests(unittest.TestCase):
    def test_quick_acceptance_meets_slo_and_caps(self) -> None:
        report = run_acceptance(quick=True)
        self.assertTrue(report["passed"], msg=json.dumps(report["checks"], ensure_ascii=False))
        self.assertTrue(all(report["checks"].values()))
        gates = report["gates"]
        self.assertGreaterEqual(gates["normal_renewal_success_rate"], 0.999)
        self.assertEqual(gates["duplicate_allocations"], 0)
        self.assertEqual(gates["reproducible_address_conflicts"], 0)
        self.assertLessEqual(gates["handoff_duration_ms"], gates["handoff_budget_ms"])
        self.assertTrue(report["incident"]["naive_negative_control"]["reproduced"])
        memory = report["campaign"]["memory"] + report["incident"]["safe"]["memory"]
        self.assertTrue(all(item["within_caps"] for item in memory))

    def test_full_renewal_campaign_is_deterministically_perfect(self) -> None:
        campaign = run_renewal_campaign(quick=False)
        self.assertTrue(campaign["passed"], msg=str(campaign["renewal_failures"][:5]))
        self.assertEqual(campaign["renewal_count"], 12_000)
        self.assertEqual(campaign["success_rate"], 1.0)
        self.assertEqual(campaign["allocation_success"], campaign["allocation_cycles"])
        self.assertEqual(campaign["invariant_violations"], [])
        self.assertEqual(campaign["unaffected_success_rate"], 1.0)

    def test_example_script_cli_replay(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "dhcp_lease_rebind_validator",
             "validate", "examples/relay-switch-incident.json", "--strict"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["violations"], [])


if __name__ == "__main__":
    unittest.main()
