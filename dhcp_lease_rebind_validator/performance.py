from __future__ import annotations

import time
from typing import Any, Mapping

from .config import ValidatorConfig
from .engine import SafeDhcpAuthority
from .identity import deterministic_rng, percentile


def _campaign_bootstrap() -> dict[str, Any]:
    relays = [
        {
            "relay_id": "relay-load-a", "tenant_id": "tenant-load-a",
            "network_id": "net-load-a", "link_id": "link-load-a",
            "relay_address": "172.40.0.1", "giaddr": "10.40.0.1",
            "circuit_id": "LOAD-A", "remote_id": "remote-load-a",
            "segment": "10.40.0.0/24", "pool_id": "pool-load-a",
        },
        {
            "relay_id": "relay-load-b", "tenant_id": "tenant-load-b",
            "network_id": "net-load-b", "link_id": "link-load-b",
            "relay_address": "172.41.0.1", "giaddr": "10.41.0.1",
            "circuit_id": "LOAD-B", "remote_id": "remote-load-b",
            "segment": "10.41.0.0/24", "pool_id": "pool-load-b",
        },
        {
            "relay_id": "relay-fault", "tenant_id": "tenant-fault",
            "network_id": "net-fault", "link_id": "link-fault",
            "relay_address": "172.43.0.1", "giaddr": "10.43.0.1",
            "circuit_id": "FAULT", "remote_id": "remote-fault",
            "segment": "10.43.0.0/24", "pool_id": "pool-fault",
        },
        {
            "relay_id": "relay-churn", "tenant_id": "tenant-churn",
            "network_id": "net-churn", "link_id": "link-churn",
            "relay_address": "172.42.0.1", "giaddr": "10.42.0.1",
            "circuit_id": "CHURN", "remote_id": "remote-churn",
            "segment": "10.42.0.0/24", "pool_id": "pool-churn",
        },
    ]
    pools = [
        {"pool_id": "pool-load-a", "tenant_id": "tenant-load-a", "network_id": "net-load-a",
         "link_id": "link-load-a", "cidr": "10.40.0.0/24", "gateway": "10.40.0.1",
         "start_ip": "10.40.0.20", "end_ip": "10.40.0.120", "static_reserved": []},
        {"pool_id": "pool-load-b", "tenant_id": "tenant-load-b", "network_id": "net-load-b",
         "link_id": "link-load-b", "cidr": "10.41.0.0/24", "gateway": "10.41.0.1",
         "start_ip": "10.41.0.20", "end_ip": "10.41.0.120", "static_reserved": []},
        {"pool_id": "pool-fault", "tenant_id": "tenant-fault", "network_id": "net-fault",
         "link_id": "link-fault", "cidr": "10.43.0.0/24", "gateway": "10.43.0.1",
         "start_ip": "10.43.0.20", "end_ip": "10.43.0.40", "static_reserved": []},
        {"pool_id": "pool-churn", "tenant_id": "tenant-churn", "network_id": "net-churn",
         "link_id": "link-churn", "cidr": "10.42.0.0/24", "gateway": "10.42.0.1",
         "start_ip": "10.42.0.20", "end_ip": "10.42.0.90", "static_reserved": []},
    ]
    servers = [
        {"server_id": "server-load-a", "address": "10.255.40.1", "status": "ACTIVE", "epoch": 1},
        {"server_id": "server-load-b", "address": "10.255.41.1", "status": "ACTIVE", "epoch": 1},
        {"server_id": "server-fault-old", "address": "10.255.43.11", "status": "ACTIVE", "epoch": 1},
        {"server_id": "server-fault-new", "address": "10.255.43.12", "status": "STANDBY", "epoch": 0},
    ]
    authorities = [
        {"link_id": "link-load-a", "server_id": "server-load-a", "epoch": 1, "status": "ACTIVE"},
        {"link_id": "link-load-b", "server_id": "server-load-b", "epoch": 1, "status": "ACTIVE"},
        {"link_id": "link-fault", "server_id": "server-fault-old", "epoch": 1, "status": "ACTIVE"},
        {"link_id": "link-churn", "server_id": "server-load-a", "epoch": 1, "status": "ACTIVE"},
    ]
    leases: list[dict[str, Any]] = []
    clients: dict[str, list[dict[str, Any]]] = {}

    def add_link_clients(link_id: str, pool_id: str, tenant_id: str, relay: str,
                         server_id: str, prefix: str, mac_prefix: int,
                         count: int, base: str) -> None:
        specs = []
        for index in range(count):
            last_octet = 20 + index
            address = f"{base}.{last_octet}"
            mac = f"aa:bb:cc:{mac_prefix:02x}:{index // 256:02x}:{index % 256:02x}"
            client_id = f"client-{prefix}-{index:03d}"
            lease_id = f"lease-{prefix}-{index:03d}"
            leases.append({
                "lease_id": lease_id, "link_id": link_id, "pool_id": pool_id,
                "tenant_id": tenant_id, "mac": mac, "client_id": client_id,
                "address": address, "state": "ACTIVE", "generation": 1,
                "revision": 1 + index, "authority_epoch": 1, "owner_server_id": server_id,
                "xid": 7000 + index, "created_at": 0.0, "committed_at": 0.0,
                "expires_at": 3600.0, "ttl_seconds": 3600.0, "renewal_count": 0,
            })
            specs.append({
                "lease_id": lease_id, "mac": mac, "client_id": client_id,
                "address": address, "server_id": server_id, "relay_id": relay,
            })
        clients[link_id] = specs

    add_link_clients("link-load-a", "pool-load-a", "tenant-load-a", "relay-load-a",
                     "server-load-a", "la", 0x4A, config_background(), "10.40.0")
    add_link_clients("link-load-b", "pool-load-b", "tenant-load-b", "relay-load-b",
                     "server-load-b", "lb", 0x4B, config_background(), "10.41.0")
    add_link_clients("link-fault", "pool-fault", "tenant-fault", "relay-fault",
                     "server-fault-old", "fa", 0x43, 16, "10.43.0")
    return {
        "config": {"seed": ValidatorConfig.seed},
        "relay_bindings": relays,
        "pools": pools,
        "servers": servers,
        "authorities": authorities,
        "reservations": [],
        "leases": leases,
        "sync_states": [
            {"server_id": "server-fault-old", "link_id": "link-fault", "cursor": 80, "status": "CURRENT", "last_sync_at": 0.0},
            {"server_id": "server-fault-new", "link_id": "link-fault", "cursor": 70, "status": "LAGGING", "last_sync_at": 0.0},
        ],
        "_clients": clients,
    }


def config_background() -> int:
    return ValidatorConfig().background_clients_per_link


def _relay_fields(bootstrap: Mapping[str, Any], relay_id: str) -> dict[str, Any]:
    for relay in bootstrap["relay_bindings"]:
        if relay["relay_id"] == relay_id:
            return {
                "relay_id": relay["relay_id"], "relay_address": relay["relay_address"],
                "giaddr": relay["giaddr"], "circuit_id": relay["circuit_id"],
                "remote_id": relay["remote_id"],
            }
    raise KeyError(relay_id)

def run_renewal_campaign(config: ValidatorConfig | None = None, quick: bool = False) -> dict[str, Any]:
    config = config or ValidatorConfig()
    count = config.quick_renewal_count if quick else config.renewal_campaign_count
    cycles = config.quick_allocation_cycles if quick else config.allocation_cycle_count
    bootstrap = _campaign_bootstrap()
    clients_by_link = bootstrap.pop("_clients")
    engine = SafeDhcpAuthority.from_bootstrap(bootstrap)
    rng = deterministic_rng(config.seed + (1 if quick else 0))

    engine.handle({"event_id": "campaign-prepare-fault", "at": 100.0, "type": "authority_prepare",
                   "link_id": "link-fault", "old_server_id": "server-fault-old",
                   "new_server_id": "server-fault-new", "epoch": 2, "required_cursor": 80})
    engine.handle({"event_id": "campaign-sync-fault", "at": 180.0, "type": "sync_progress",
                   "server_id": "server-fault-new", "link_id": "link-fault",
                   "cursor": 80, "lag_revisions": 0, "status": "CURRENT"})
    engine.handle({"event_id": "campaign-commit-fault", "at": 250.0, "type": "authority_commit",
                   "link_id": "link-fault"})

    links = ["link-load-a", "link-load-b", "link-fault"]
    weights = [0.45, 0.45, 0.10]
    attempts = {link: 0 for link in links}
    successes = {link: 0 for link in links}
    failures: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    stale_fenced = 0

    for index in range(count):
        at = 1000.0 + index * 0.05
        link_id = rng.choices(links, weights=weights, k=1)[0]
        client = rng.choice(clients_by_link[link_id])
        attempts[link_id] += 1
        current_server_id = (
            "server-fault-new" if link_id == "link-fault" else client["server_id"]
        )
        state_roll = rng.random()
        client_state = "RENEW" if state_roll < 0.80 else ("REBIND" if state_roll < 0.95 else "INIT-REBOOT")
        address_field = "requested_ip" if client_state == "INIT-REBOOT" else "ciaddr"
        if index % 37 == 0 and link_id == "link-fault":
            stale = engine.handle({
                "event_id": f"campaign-stale-{index}", "at": at, "type": "message",
                "message_type": "RENEW", "server_id": "server-fault-old",
                **_relay_fields(bootstrap, client["relay_id"]),
                "mac": client["mac"], "client_id": client["client_id"],
                "xid": 80000 + index, "client_state": "RENEW",
                "ciaddr": client["address"], "lease_id": client["lease_id"],
                "lease_generation": 1,
            })
            if stale.code == "STALE_AUTHORITY_FENCED":
                stale_fenced += 1

        started = time.perf_counter_ns()
        outcome = engine.handle({
            "event_id": f"campaign-renew-{index}", "at": at, "type": "message",
            "message_type": "REQUEST", "server_id": current_server_id,
            **_relay_fields(bootstrap, client["relay_id"]),
            "mac": client["mac"], "client_id": client["client_id"],
            "xid": 81000 + index, "client_state": client_state,
            address_field: client["address"], "lease_id": client["lease_id"],
            "lease_generation": 1,
        })
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        latencies_ms.append(elapsed_ms)
        engine.latency_samples.append(elapsed_ms)
        if outcome.response_type == "ACK" and outcome.accepted:
            successes[link_id] += 1
        else:
            failures.append({"index": index, "link_id": link_id, "code": outcome.code,
                             "event_id": outcome.event_id, "message": outcome.message})

    allocation_success = 0
    allocation_failures: list[dict[str, Any]] = []
    churn_relay = _relay_fields(bootstrap, "relay-churn")
    for index in range(cycles):
        address = f"10.42.0.{20 + (index % 30)}"
        mac = f"aa:bb:cc:00:02:{index % 256:02x}"
        client_id = f"churn-client-{index:04d}"
        offer_id = f"offer-churn-{index:04d}"
        lease_id = f"lease-churn-{index:04d}"
        discover = engine.handle({
            "event_id": f"churn-discover-{index}", "at": 2000.0 + index,
            "type": "message", "message_type": "DISCOVER", "server_id": "server-load-a",
            **churn_relay, "mac": mac, "client_id": client_id, "xid": 90000 + index,
            "requested_ip": address, "offer_id": offer_id, "lease_id": lease_id,
        })
        request = engine.handle({
            "event_id": f"churn-request-{index}", "at": 2001.0 + index,
            "type": "message", "message_type": "REQUEST", "server_id": "server-load-a",
            **churn_relay, "mac": mac, "client_id": client_id, "xid": 90000 + index,
            "client_state": "INIT", "requested_ip": address, "offer_id": offer_id,
            "lease_id": lease_id, "lease_generation": 1,
        })
        release = engine.handle({
            "event_id": f"churn-release-{index}", "at": 2002.0 + index,
            "type": "message", "message_type": "RELEASE", "server_id": "server-load-a",
            **churn_relay, "mac": mac, "client_id": client_id, "xid": 90000 + index,
            "ciaddr": address, "lease_id": lease_id, "lease_generation": 1,
        })
        if (discover.response_type == "OFFER" and request.response_type == "ACK"
                and release.code == "RELEASE_APPLIED"):
            allocation_success += 1
        else:
            allocation_failures.append({
                "index": index, "discover": discover.code, "request": request.code,
                "release": release.code, "address": address,
            })

    invariant_violations = engine.audit_invariants()
    success_rate = successes["link-load-a"] + successes["link-load-b"] + successes["link-fault"]
    success_rate /= count
    unaffected_success = successes["link-load-a"] + successes["link-load-b"]
    unaffected_attempts = attempts["link-load-a"] + attempts["link-load-b"]
    report = {
        "mode": "quick" if quick else "full",
        "seed": config.seed,
        "renewal_count": count,
        "renewal_success": sum(successes.values()),
        "success_rate": success_rate,
        "success_ratio_floor": config.success_ratio_floor,
        "slo_pass": success_rate >= config.success_ratio_floor and not failures,
        "attempts_by_link": attempts,
        "success_by_link": successes,
        "unaffected_links": {
            "link-load-a": {
                "attempts": attempts["link-load-a"], "successes": successes["link-load-a"],
                "success_rate": successes["link-load-a"] / attempts["link-load-a"],
            },
            "link-load-b": {
                "attempts": attempts["link-load-b"], "successes": successes["link-load-b"],
                "success_rate": successes["link-load-b"] / attempts["link-load-b"],
            },
        },
        "unaffected_success_rate": unaffected_success / unaffected_attempts,
        "stale_authority_messages_fenced": stale_fenced,
        "allocation_cycles": cycles,
        "allocation_success": allocation_success,
        "allocation_success_rate": allocation_success / cycles,
        "allocation_failures": allocation_failures[:20],
        "renewal_failures": failures[:20],
        "latency_ms": {
            "p50": percentile(latencies_ms, 0.50),
            "p95": percentile(latencies_ms, 0.95),
            "p99": percentile(latencies_ms, 0.99),
            "max": max(latencies_ms) if latencies_ms else 0.0,
        },
        "invariant_violations": invariant_violations,
        "memory": engine.memory_report(),
        "counts": engine.counts(),
        "passed": (
            success_rate >= config.success_ratio_floor
            and not failures and not invariant_violations
            and allocation_success == cycles
            and unaffected_success == unaffected_attempts
        ),
    }
    return report
