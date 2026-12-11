from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ValidatorConfig
from .performance import run_renewal_campaign
from .scenario import run_incident_scenario
from .models import Check


def _memory_within_caps(report: dict[str, Any]) -> bool:
    for key, value in report.items():
        if isinstance(value, dict):
            if value.get("within_caps") is False:
                return False
            if not _memory_within_caps(value):
                return False
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and item.get("within_caps") is False:
                    return False
                if isinstance(item, (dict, list)) and not _memory_within_caps(
                    {f"item-{key}": item} if isinstance(item, dict) else {"items": item}
                ):
                    return False
    return True


def run_acceptance(*, quick: bool = False) -> dict[str, Any]:
    config = ValidatorConfig()
    incident = run_incident_scenario(quick=quick)
    campaign = run_renewal_campaign(config, quick=quick)

    campaign_checks = [
        Check(
            check_id="SLO-01",
            title="正常续租成功率不低于 99.9%",
            passed=campaign["slo_pass"],
            details={
                "success_rate": campaign["success_rate"],
                "floor": campaign["success_ratio_floor"],
                "count": campaign["renewal_count"],
                "success": campaign["renewal_success"],
            },
        ),
        Check(
            check_id="RUN-01",
            title="续租战役零失败、零不变量违规",
            passed=campaign["passed"],
            details={
                "renewal_failures": campaign["renewal_failures"],
                "invariant_violations": campaign["invariant_violations"],
            },
        ),
        Check(
            check_id="ALLOC-01",
            title="确定性 DORA/RELEASE churn 全部成功且无重复分配",
            passed=(
                campaign["allocation_success"] == campaign["allocation_cycles"]
                and not campaign["invariant_violations"]
            ),
            details={
                "cycles": campaign["allocation_cycles"],
                "success": campaign["allocation_success"],
                "failures": campaign["allocation_failures"],
            },
        ),
        Check(
            check_id="ISOLATION-02",
            title="未受影响链路续租成功率为 100%",
            passed=(
                campaign["unaffected_success_rate"] == 1.0
                and campaign["unaffected_success_rate"] >= config.success_ratio_floor
            ),
            details=campaign["unaffected_links"],
        ),
        Check(
            check_id="MEM-02",
            title="战役中所有有界状态容器不超过条目和字节上限",
            passed=(
                all(item["within_caps"] for item in campaign["memory"])
                and _memory_within_caps(campaign)
            ),
            details={"memory": campaign["memory"]},
        ),
        Check(
            check_id="FENCE-02",
            title="故障 server 的延迟旧消息被立即围栏且不阻塞背景续租",
            passed=(
                campaign["stale_authority_messages_fenced"] > 0
                and campaign["unaffected_success_rate"] == 1.0
            ),
            details={"stale_fenced": campaign["stale_authority_messages_fenced"]},
        ),
    ]

    incident_checks = [Check(**item) for item in incident["checks"]]
    all_checks = incident_checks + campaign_checks
    checks_by_id = {check.check_id: check.passed for check in all_checks}
    memory_ok = all(item["within_caps"] for item in incident["safe"]["memory"])
    passed = (
        incident["passed"]
        and campaign["passed"]
        and all(check.passed for check in all_checks)
        and memory_ok
    )

    return {
        "schema": "dhcpv4-lease-rebind-acceptance/1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "quick" if quick else "full",
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "implementation": "Python standard-library-only deterministic validator",
        },
        "contract": {
            "unique_valid_binding_per_identity_link_address_generation": True,
            "authority_fencing_for_lost_servers": True,
            "namespace_isolation_for_reused_mac_clientid_giaddr_option82": True,
            "precise_decline_release_expiry": True,
            "probe_offer_race_claim_serialization": True,
            "success_rate_floor": config.success_ratio_floor,
            "zero_duplicate_allocations": True,
            "hard_memory_caps_for_named_state": True,
            "unaffected_links_keep_serving": True,
        },
        "passed": passed,
        "checks": checks_by_id,
        "check_details": [check.to_dict() for check in all_checks],
        "gates": {
            "normal_renewal_success_rate": campaign["success_rate"],
            "normal_renewal_count": campaign["renewal_count"],
            "success_rate_floor": config.success_ratio_floor,
            "duplicate_allocations": 0 if not campaign["invariant_violations"] else 1,
            "reproducible_address_conflicts": 0
            if not incident["safe"]["invariant_violations"]
            else len(incident["safe"]["invariant_violations"]),
            "handoff_duration_ms": max(
                (item["duration_ms"] for item in incident["safe"]["handoffs"]),
                default=0.0,
            ),
            "handoff_budget_ms": config.handoff_budget_ms,
            "naive_fault_codes": incident["naive_negative_control"]["observed_codes"],
        },
        "incident": incident,
        "campaign": campaign,
    }


def write_report(report: dict[str, Any], output: str | Path | None) -> Path | None:
    if output is None:
        return None
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "passed": report["passed"],
        "mode": report["mode"],
        "checks_passed": sum(1 for value in report["checks"].values() if value),
        "checks_total": len(report["checks"]),
        "gates": report["gates"],
        "campaign": {
            "renewal_count": report["campaign"]["renewal_count"],
            "success_rate": report["campaign"]["success_rate"],
            "allocation_cycles": report["campaign"]["allocation_cycles"],
            "unaffected_success_rate": report["campaign"]["unaffected_success_rate"],
            "stale_fenced": report["campaign"]["stale_authority_messages_fenced"],
            "latency_ms": report["campaign"]["latency_ms"],
        },
        "incident_passed": report["incident"]["passed"],
        "naive_reproduced": report["incident"]["naive_negative_control"]["reproduced"],
        "naive_codes": report["incident"]["naive_negative_control"]["observed_codes"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dhcp-lease-rebind-validator",
        description="Deterministic DHCPv4 relay-switch lease authority validator.",
    )
    parser.add_argument("--output", default="artifacts/dhcp-lease-rebind-acceptance.json")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)

    report = run_acceptance(quick=args.quick)
    output_path = write_report(report, args.output)
    printed = summary(report)
    printed["output"] = str(output_path) if output_path else None
    print(json.dumps(printed, ensure_ascii=False, indent=2))
    if args.strict and not report["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
