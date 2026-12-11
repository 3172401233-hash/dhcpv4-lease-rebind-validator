from __future__ import annotations

from typing import Any, Sequence

from .config import ValidatorConfig
from .models import Check, Outcome

REQUIRED_NAIVE_CODES = {
    "DUPLICATE_ADDRESS_OWNERSHIP",
    "REUSED_RELAY_LABEL_CROSS_LINK",
    "MAC_CLIENT_ID_DUAL_BINDING",
    "LOST_AUTHORITY_SERVER_STILL_SERVING",
    "DECLINE_STALE_SERVER_REOFFER",
    "RELEASE_WRONG_SERVER_DELETED_NEW_LEASE",
    "EXPIRY_FENCED_SERVER_RECLAIMS_STALE_VIEW",
    "NAK_STORM_FROM_MULTIPLE_UNAUTHORITATIVE_SERVERS",
}

DEFAULT_CONFIG = ValidatorConfig()

STALE_AFTER_COMMIT_IDS = [
    "alpha-renew-old-late-1320",
    "alpha-init-old-late-1360",
    "sigma-discover-old-1463",
    "sigma-request-old-1464",
    "epsilon-discover-old-1530",
    "epsilon-request-old-1531",
    "beta-release-old-wrong-1700",
    "zeta-request-old-2010",
]


def _check(check_id: str, title: str, passed: bool, **details: Any) -> Check:
    return Check(check_id=check_id, title=title, passed=passed, details=details)


def verify_incident(
    safe: Any,
    outcomes: Sequence[Outcome],
    invariant_violations: list[dict[str, Any]],
    naive: Any,
    nak_storm: dict[str, Any],
    quick: bool = False,
) -> list[Check]:
    by_id = {outcome.event_id: outcome for outcome in outcomes}
    checks: list[Check] = []

    def outcome(event_id: str) -> Outcome | None:
        return by_id.get(event_id)

    checks.append(_check(
        "IDENT-01",
        "每个链路、MAC、client-id 和地址只有一份有效绑定",
        not invariant_violations,
        violation_count=len(invariant_violations),
        violations=invariant_violations,
    ))

    stale_outcomes = [outcome(event_id) for event_id in STALE_AFTER_COMMIT_IDS]
    stale_ok = (
        all(item is not None for item in stale_outcomes)
        and all(
            item is not None
            and not item.accepted
            and item.code == "STALE_AUTHORITY_FENCED"
            and item.response_type is None
            for item in stale_outcomes
        )
    )
    checks.append(_check(
        "AUTH-01",
        "失去权威的旧 server 不提供、续租、DECLINE 或 RELEASE",
        stale_ok,
        stale_event_count=len(STALE_AFTER_COMMIT_IDS),
        codes={item.event_id: item.code if item else "MISSING" for item in stale_outcomes},
        blocked_count=len(safe.blocked_hazards),
    ))

    early_discover = outcome("gamma-discover-early")
    early_request = outcome("gamma-request-early")
    commit = outcome("auth-commit-a")
    handoff = commit.details if commit is not None else {}
    barrier_ok = (
        early_discover is not None and early_discover.code == "AUTHORITY_SYNC_PENDING"
        and early_request is not None and early_request.code == "AUTHORITY_SYNC_PENDING"
        and commit is not None and commit.accepted and commit.code == "AUTHORITY_COMMITTED"
        and handoff.get("sync_cursor", 0) >= 24
        and handoff.get("duration_ms", float("inf")) <= DEFAULT_CONFIG.handoff_budget_ms
        and safe.leases.get("lease-gamma-20") is None
    )
    checks.append(_check(
        "SYNC-01",
        "复制屏障完成后才移交权威，切换耗时和同步游标可验证",
        barrier_ok,
        early_codes=[early_discover.code if early_discover else None,
                     early_request.code if early_request else None],
        handoff=handoff,
        budget_ms=DEFAULT_CONFIG.handoff_budget_ms,
    ))

    alpha_init = outcome("alpha-init-reboot-1280")
    alpha_rebind = outcome("alpha-rebind-new-1340")
    alpha_renew = outcome("alpha-renew-new-1380")
    mac_old_generation = outcome("macchange-old-cid-renew-1420")
    zeta_naks = [outcome(f"zeta-nak-{2000 + index}") for index in range(3)]
    switch_ok = (
        alpha_init is not None and alpha_init.code == "ACK_INIT_REBOOT_BINDING"
        and alpha_init.response_ip == "10.0.0.21"
        and alpha_rebind is not None and alpha_rebind.code == "ACK_REBOUND"
        and alpha_rebind.response_ip == "10.0.0.21"
        and alpha_renew is not None and alpha_renew.code == "ACK_RENEWED"
        and alpha_renew.response_ip == "10.0.0.21"
        and mac_old_generation is not None and mac_old_generation.response_type == "NAK"
        and mac_old_generation.code == "LEASE_GENERATION_MISMATCH"
        and all(item is not None and item.response_type == "NAK" for item in zeta_naks)
    )
    alpha_lease = safe.leases.get("lease-a-alpha-1")
    mac_lease = safe.leases.get("lease-a-macchange-1")
    checks.append(_check(
        "SWITCH-01",
        "切换客户端获得原绑定 ACK，旧身份/无效请求得到明确 NAK",
        switch_ok and alpha_lease is not None and alpha_lease.address == "10.0.0.21"
        and mac_lease is not None and mac_lease.client_id == "client-mac-cid-new"
        and mac_lease.generation == 2,
        alpha_renewal_count=alpha_lease.renewal_count if alpha_lease else 0,
        mac_generation=mac_lease.generation if mac_lease else None,
        zeta_nak_count=sum(item is not None and item.response_type == "NAK" for item in zeta_naks),
    ))

    beta_b_renew = outcome("beta-b-renew-1430")
    gamma_b_request = outcome("gamma-b-request-1450")
    link_b_ok = (
        beta_b_renew is not None and beta_b_renew.response_type == "ACK"
        and beta_b_renew.response_ip == "10.0.0.20" and beta_b_renew.link_id == "link-b"
        and gamma_b_request is not None and gamma_b_request.response_type == "ACK"
        and gamma_b_request.response_ip == "10.0.0.25" and gamma_b_request.link_id == "link-b"
        and safe.leases.get("lease-b-beta-20") is not None
        and safe.leases.get("lease-b-gamma-25") is not None
    )
    checks.append(_check(
        "LINK-01",
        "复用 GIADDR/Option82/MAC/地址按 relay 身份、租户和链路隔离",
        link_b_ok,
        reused_labels=[
            {"giaddr": "10.0.0.1", "circuit_id": "ETH/1", "links": ["link-a", "link-b"]}
        ],
    ))

    tau_decline = outcome("tau-decline-1520")
    tau_lease = safe.leases.get("lease-tau-28")
    tau_claim = safe._claim("link-a", "10.0.0.28")
    epsilon_new_discover = outcome("epsilon-discover-new-1540")
    invalid_reservation_decline = outcome("gamma-decline-reservation-1600")
    invalid_alpha_decline = outcome("gamma-decline-alpha-21-1610")
    decline_ok = (
        tau_decline is not None and tau_decline.code == "DECLINE_LEASE_QUARANTINED"
        and tau_lease is not None and tau_lease.state == "DECLINED"
        and tau_claim is not None and tau_claim.state == "DECLINED"
        and epsilon_new_discover is not None and epsilon_new_discover.response_ip == "10.0.0.29"
        and invalid_reservation_decline is not None
        and invalid_reservation_decline.code == "DECLINE_NO_ORIGINAL_BINDING"
        and invalid_alpha_decline is not None
        and invalid_alpha_decline.code == "DECLINE_NOT_ORIGINAL_BINDING"
        and safe.leases.get("lease-a-alpha-1") is not None
    )
    checks.append(_check(
        "DECLINE-01",
        "DECLINE 只隔离原租约地址，错误身份/错误 server 不删除他人绑定",
        decline_ok,
        tau_state=tau_lease.state if tau_lease else None,
        tau_claim_state=tau_claim.state if tau_claim else None,
        epsilon_address=epsilon_new_discover.response_ip if epsilon_new_discover else None,
    ))

    wrong_release = outcome("beta-release-old-wrong-1700")
    reservation_release = outcome("beta-release-new-reservation-1710")
    rho_release = outcome("rho-release-new-1720")
    beta_reservation = safe.reservations.get("res-a-beta-20")
    rho_lease = safe.leases.get("lease-rho-26")
    release_ok = (
        wrong_release is not None and wrong_release.code == "STALE_AUTHORITY_FENCED"
        and reservation_release is not None
        and reservation_release.code == "RELEASE_RESERVATION_APPLIED"
        and beta_reservation is not None and beta_reservation.active is False
        and safe._claim("link-a", "10.0.0.20") is None
        and rho_release is not None and rho_release.code == "RELEASE_APPLIED"
        and rho_lease is not None and rho_lease.state == "RELEASED"
        and safe._claim("link-a", "10.0.0.26") is None
    )
    checks.append(_check(
        "RELEASE-01",
        "RELEASE 按原租约/预留实例和身份生效，错误 server 的删除被围栏",
        release_ok,
        beta_reservation_active=beta_reservation.active if beta_reservation else None,
        rho_state=rho_lease.state if rho_lease else None,
    ))

    expiry_renew = outcome("expiry-renew-1750")
    stale_expiry = outcome("expiry-old-stale-1900")
    current_expiry = outcome("expiry-current-reclaim-5400")
    expiry_lease = safe.leases.get("lease-a-expiry-1")
    expiry_ok = (
        expiry_renew is not None and expiry_renew.response_type == "ACK"
        and expiry_lease is not None and expiry_lease.revision == 13
        and stale_expiry is not None and stale_expiry.code == "EXPIRY_REVISION_STALE"
        and current_expiry is not None and current_expiry.code == "LEASE_EXPIRED"
        and expiry_lease is not None and expiry_lease.state == "EXPIRED"
        and safe._claim("link-a", "10.0.0.23") is None
    )
    checks.append(_check(
        "EXPIRE-01",
        "延迟过期只作用于旧 revision；续租后的新 revision 不会被回收",
        expiry_ok,
        revision=expiry_lease.revision if expiry_lease else None,
        stale_code=stale_expiry.code if stale_expiry else None,
    ))

    rho_discover = outcome("rho-discover-1460")
    rho_request = outcome("rho-request-1470")
    sigma_old_discover = outcome("sigma-discover-old-1463")
    sigma_new_discover = outcome("sigma-discover-new-1465")
    sigma_new_request = outcome("sigma-request-new-1466")
    probe_race_ok = (
        rho_discover is not None and rho_discover.response_ip == "10.0.0.26"
        and rho_request is not None and rho_request.response_type == "ACK"
        and rho_request.response_ip == "10.0.0.26"
        and sigma_old_discover is not None and sigma_old_discover.code == "STALE_AUTHORITY_FENCED"
        and sigma_new_discover is not None and sigma_new_discover.response_ip == "10.0.0.27"
        and sigma_new_request is not None and sigma_new_request.response_type == "ACK"
        and sigma_new_request.response_ip == "10.0.0.27"
        and len(safe.probes) >= 3
    )
    checks.append(_check(
        "PROBE-01",
        "探测与未提交 offer 交错时，offer claim 保证两个客户端得到不同地址",
        probe_race_ok,
        probe_records=len(safe.probes),
        rho_address="10.0.0.26", sigma_address="10.0.0.27",
    ))

    isolation_ids = [
        "bg-b-renew-100", "bg-c-renew-100", "bg-c-renew-1700", "bg-c-renew-2000",
        "beta-b-renew-1430", "gamma-b-request-1450",
        "c-new-discover-1750", "c-new-request-1751", "c-new-release-1800",
    ]
    isolation_results = [outcome(item) for item in isolation_ids]
    isolation_ok = all(
        item is not None and item.accepted
        and (item.response_type in {"ACK", "OFFER"} or item.code == "RELEASE_APPLIED")
        for item in isolation_results
    )
    checks.append(_check(
        "ISOLATION-01",
        "未受影响链路和地址池在故障切换期间持续分配与续租",
        isolation_ok,
        events=[{"id": item_id, "code": outcome(item_id).code if outcome(item_id) else "MISSING"}
                for item_id in isolation_ids],
    ))

    memory_usage = safe.memory_report()
    memory_ok = all(item["within_caps"] for item in memory_usage)
    named_families = {
        "leases": "leases", "offers": "offers", "probe_records": "probe_records",
        "relay_bindings": "relay_bindings", "server_sync_states": "server_sync_states",
    }
    usage_by_name = {item["name"]: item for item in memory_usage}
    named_ok = all(name in usage_by_name for name in named_families.values())
    checks.append(_check(
        "MEM-01",
        "租约、offer、探测、relay 绑定和 server 同步状态均有条目/字节上限",
        memory_ok and named_ok,
        usage=memory_usage,
    ))

    nak_outcomes = [item for item in outcomes if item.response_type == "NAK"]
    stale_naks = [item for item in nak_outcomes if item.event_id in STALE_AFTER_COMMIT_IDS]
    nak_ok = len(stale_naks) == 0 and nak_storm.get("nak_count", 0) >= 10
    checks.append(_check(
        "NAK-01",
        "权威路径只有必要的明确 NAK，失去权威的 server 不制造 NAK 风暴",
        nak_ok,
        authoritative_nak_count=len(nak_outcomes),
        stale_nak_count=len(stale_naks),
        naive_storm_nak_count=nak_storm.get("nak_count"),
    ))

    observed_naive = set(naive.violation_codes) | set(nak_storm.get("violation_codes", []))
    missing_naive = sorted(REQUIRED_NAIVE_CODES - observed_naive)
    checks.append(_check(
        "NEG-01",
        "朴素负对照稳定复现重复归属、跨链路复用、错误删除和 NAK 风暴",
        not missing_naive,
        observed_codes=sorted(observed_naive),
        missing_codes=missing_naive,
        violation_count=len(naive.violations) + len(nak_storm.get("violations", [])),
    ))

    return checks
