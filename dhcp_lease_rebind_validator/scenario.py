from __future__ import annotations

from typing import Any

from .config import ValidatorConfig
from .engine import SafeDhcpAuthority
from .naive import NaiveDhcpCluster, run_naive_nak_storm
from .verify import verify_incident

ALPHA_MAC = "aa:bb:cc:00:00:01"
BETA_MAC = "aa:bb:cc:00:00:02"
GAMMA_MAC = "aa:bb:cc:00:00:03"
MAC_CHANGE_MAC = "aa:bb:cc:00:00:05"
EXPIRY_MAC = "aa:bb:cc:00:00:06"
IOTA_MAC = "aa:bb:cc:00:00:07"

RELAY_A = {
    "relay_id": "relay-a",
    "tenant_id": "tenant-a",
    "network_id": "net-a",
    "link_id": "link-a",
    "relay_address": "172.16.0.1",
    "giaddr": "10.0.0.1",
    "circuit_id": "ETH/1",
    "remote_id": "remote-a",
    "segment": "10.0.0.0/24",
    "pool_id": "pool-a",
}
RELAY_B = {
    "relay_id": "relay-b",
    "tenant_id": "tenant-b",
    "network_id": "net-b",
    "link_id": "link-b",
    "relay_address": "172.17.0.1",
    "giaddr": "10.0.0.1",
    "circuit_id": "ETH/1",
    "remote_id": "remote-b",
    "segment": "10.0.0.0/24",
    "pool_id": "pool-b",
}
RELAY_C = {
    "relay_id": "relay-c",
    "tenant_id": "tenant-c",
    "network_id": "net-c",
    "link_id": "link-c",
    "relay_address": "172.18.0.1",
    "giaddr": "192.168.10.1",
    "circuit_id": "ETH/2",
    "remote_id": "remote-c",
    "segment": "192.168.10.0/24",
    "pool_id": "pool-c",
}


def event(event_id: str, at: float, event_type: str = "message", **payload: Any) -> dict[str, Any]:
    return {"event_id": event_id, "at": at, "type": event_type, **payload}


def dhcp(
    event_id: str,
    at: float,
    message_type: str,
    server_id: str,
    relay: dict[str, Any],
    mac: str,
    client_id: str,
    xid: int,
    **payload: Any,
) -> dict[str, Any]:
    return event(
        event_id,
        at,
        "message",
        message_type=message_type,
        server_id=server_id,
        **{key: relay[key] for key in (
            "relay_id", "relay_address", "giaddr", "circuit_id", "remote_id"
        )},
        mac=mac,
        client_id=client_id,
        xid=xid,
        **payload,
    )


def build_incident_bootstrap() -> dict[str, Any]:
    link_c_leases = []
    for index in range(1, 9):
        last = f"{index:02d}"
        link_c_leases.append({
            "lease_id": f"lease-c-{last}",
            "link_id": "link-c",
            "pool_id": "pool-c",
            "tenant_id": "tenant-c",
            "mac": f"aa:bb:cc:00:01:{index:02x}",
            "client_id": f"client-c-{last}",
            "address": f"192.168.10.{9 + index}",
            "state": "ACTIVE",
            "kind": "DYNAMIC",
            "generation": 1,
            "revision": 10 + index,
            "authority_epoch": 1,
            "owner_server_id": "server-c",
            "xid": 3000 + index,
            "created_at": 0.0,
            "committed_at": 0.0,
            "expires_at": 3600.0,
            "ttl_seconds": 3600.0,
            "renewal_count": 0,
        })
    return {
        "schema": "dhcpv4-lease-rebind-bootstrap/1",
        "config": {"seed": ValidatorConfig.seed},
        "relay_bindings": [RELAY_A, RELAY_B, RELAY_C],
        "pools": [
            {
                "pool_id": "pool-a", "tenant_id": "tenant-a", "network_id": "net-a",
                "link_id": "link-a", "cidr": "10.0.0.0/24", "gateway": "10.0.0.1",
                "start_ip": "10.0.0.20", "end_ip": "10.0.0.40", "static_reserved": [],
            },
            {
                "pool_id": "pool-b", "tenant_id": "tenant-b", "network_id": "net-b",
                "link_id": "link-b", "cidr": "10.0.0.0/24", "gateway": "10.0.0.1",
                "start_ip": "10.0.0.20", "end_ip": "10.0.0.40", "static_reserved": [],
            },
            {
                "pool_id": "pool-c", "tenant_id": "tenant-c", "network_id": "net-c",
                "link_id": "link-c", "cidr": "192.168.10.0/24", "gateway": "192.168.10.1",
                "start_ip": "192.168.10.10", "end_ip": "192.168.10.120", "static_reserved": [],
            },
        ],
        "servers": [
            {"server_id": "server-old", "address": "10.255.0.11", "status": "ACTIVE", "epoch": 1},
            {"server_id": "server-new", "address": "10.255.0.12", "status": "STANDBY", "epoch": 0},
            {"server_id": "server-b", "address": "10.255.0.21", "status": "ACTIVE", "epoch": 1},
            {"server_id": "server-c", "address": "10.255.0.31", "status": "ACTIVE", "epoch": 1},
        ],
        "authorities": [
            {"link_id": "link-a", "server_id": "server-old", "epoch": 1, "status": "ACTIVE"},
            {"link_id": "link-b", "server_id": "server-b", "epoch": 1, "status": "ACTIVE"},
            {"link_id": "link-c", "server_id": "server-c", "epoch": 1, "status": "ACTIVE"},
        ],
        "reservations": [
            {
                "reservation_id": "res-a-beta-20", "link_id": "link-a", "pool_id": "pool-a",
                "tenant_id": "tenant-a", "address": "10.0.0.20", "mac": BETA_MAC,
                "client_id": "client-beta-cid-a", "created_at": 0.0, "active": True,
            }
        ],
        "leases": [
            {
                "lease_id": "lease-a-alpha-1", "link_id": "link-a", "pool_id": "pool-a",
                "tenant_id": "tenant-a", "mac": ALPHA_MAC, "client_id": "client-alpha-cid-old",
                "address": "10.0.0.21", "state": "ACTIVE", "generation": 1, "revision": 10,
                "authority_epoch": 1, "owner_server_id": "server-old", "xid": 1001,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 3600.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            {
                "lease_id": "lease-a-macchange-1", "link_id": "link-a", "pool_id": "pool-a",
                "tenant_id": "tenant-a", "mac": MAC_CHANGE_MAC, "client_id": "client-mac-cid-old",
                "address": "10.0.0.22", "state": "ACTIVE", "generation": 1, "revision": 11,
                "authority_epoch": 1, "owner_server_id": "server-old", "xid": 1101,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 3600.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            {
                "lease_id": "lease-a-expiry-1", "link_id": "link-a", "pool_id": "pool-a",
                "tenant_id": "tenant-a", "mac": EXPIRY_MAC, "client_id": "client-expiry-cid",
                "address": "10.0.0.23", "state": "ACTIVE", "generation": 1, "revision": 12,
                "authority_epoch": 1, "owner_server_id": "server-old", "xid": 1201,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 1800.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            {
                "lease_id": "lease-a-iota-1", "link_id": "link-a", "pool_id": "pool-a",
                "tenant_id": "tenant-a", "mac": IOTA_MAC, "client_id": "client-iota-cid",
                "address": "10.0.0.24", "state": "ACTIVE", "generation": 1, "revision": 13,
                "authority_epoch": 1, "owner_server_id": "server-old", "xid": 1301,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 3600.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            {
                "lease_id": "lease-b-alpha-1", "link_id": "link-b", "pool_id": "pool-b",
                "tenant_id": "tenant-b", "mac": ALPHA_MAC, "client_id": "client-alpha-cid-b",
                "address": "10.0.0.21", "state": "ACTIVE", "generation": 1, "revision": 20,
                "authority_epoch": 1, "owner_server_id": "server-b", "xid": 2001,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 3600.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            {
                "lease_id": "lease-b-beta-20", "link_id": "link-b", "pool_id": "pool-b",
                "tenant_id": "tenant-b", "mac": BETA_MAC, "client_id": "client-beta-cid-b",
                "address": "10.0.0.20", "state": "ACTIVE", "generation": 1, "revision": 21,
                "authority_epoch": 1, "owner_server_id": "server-b", "xid": 2002,
                "created_at": 0.0, "committed_at": 0.0, "expires_at": 3600.0,
                "ttl_seconds": 3600.0, "renewal_count": 0,
            },
            *link_c_leases,
        ],
        "sync_states": [
            {"server_id": "server-old", "link_id": "link-a", "cursor": 24, "lag_revisions": 0, "status": "CURRENT", "last_sync_at": 0.0},
            {"server_id": "server-new", "link_id": "link-a", "cursor": 18, "lag_revisions": 6, "status": "LAGGING", "last_sync_at": 0.0},
            {"server_id": "server-b", "link_id": "link-b", "cursor": 12, "lag_revisions": 0, "status": "CURRENT", "last_sync_at": 0.0},
            {"server_id": "server-c", "link_id": "link-c", "cursor": 12, "lag_revisions": 0, "status": "CURRENT", "last_sync_at": 0.0},
        ],
    }


def build_incident_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    append = events.append

    append(dhcp("bg-b-renew-100", 100, "REQUEST", "server-b", RELAY_B, ALPHA_MAC,
                "client-alpha-cid-b", 2001, client_state="RENEW", ciaddr="10.0.0.21",
                lease_id="lease-b-alpha-1", lease_generation=1))
    append(dhcp("bg-c-renew-100", 100, "REQUEST", "server-c", RELAY_C,
                "aa:bb:cc:00:01:01", "client-c-01", 3001, client_state="RENEW",
                ciaddr="192.168.10.10", lease_id="lease-c-01", lease_generation=1))
    append(dhcp("a-renew-old-500", 500, "REQUEST", "server-old", RELAY_A, ALPHA_MAC,
                "client-alpha-cid-old", 1002, client_state="RENEW", ciaddr="10.0.0.21",
                lease_id="lease-a-alpha-1", lease_generation=1))

    append(event("auth-prepare-a", 1000, "authority_prepare", link_id="link-a",
                old_server_id="server-old", new_server_id="server-new", epoch=2,
                required_cursor=24))
    append(dhcp("gamma-discover-early", 1050, "DISCOVER", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4001, requested_ip="10.0.0.20",
                offer_id="offer-gamma-early", lease_id="lease-gamma-20"))
    append(dhcp("gamma-request-early", 1080, "REQUEST", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4001, client_state="INIT-REBOOT",
                requested_ip="10.0.0.20", offer_id="offer-gamma-early",
                lease_id="lease-gamma-20", lease_generation=1))
    append(event("sync-new-1100", 1100, "sync_progress", server_id="server-new",
                link_id="link-a", cursor=20, lag_revisions=4, status="LAGGING"))
    append(event("sync-new-1200", 1200, "sync_progress", server_id="server-new",
                link_id="link-a", cursor=24, lag_revisions=0, status="CURRENT"))
    append(event("auth-commit-a", 1250, "authority_commit", link_id="link-a",
                old_server_id="server-old", new_server_id="server-new", epoch=2))
    append(event("reconcile-after-commit", 1260, "reconcile", link_id="link-a"))

    append(dhcp("alpha-init-reboot-1280", 1280, "REQUEST", "server-new", RELAY_A,
                ALPHA_MAC, "client-alpha-cid-old", 1004, client_state="INIT-REBOOT",
                requested_ip="10.0.0.21", lease_id="lease-a-alpha-1", lease_generation=1))
    append(dhcp("gamma-discover-new-1300", 1300, "DISCOVER", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4002, offer_id="offer-gamma-new-25",
                lease_id="lease-gamma-25"))
    append(dhcp("gamma-request-new-1310", 1310, "REQUEST", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4002, client_state="INIT",
                requested_ip="10.0.0.25", offer_id="offer-gamma-new-25",
                lease_id="lease-gamma-25", lease_generation=1))
    append(dhcp("alpha-renew-old-late-1320", 1320, "REQUEST", "server-old", RELAY_A,
                ALPHA_MAC, "client-alpha-cid-old", 1005, client_state="RENEW",
                ciaddr="10.0.0.21", lease_id="lease-a-alpha-1", lease_generation=1))
    append(dhcp("alpha-rebind-new-1340", 1340, "REQUEST", "server-new", RELAY_A,
                ALPHA_MAC, "client-alpha-cid-old", 1006, client_state="REBIND",
                ciaddr="10.0.0.21", lease_id="lease-a-alpha-1", lease_generation=1))
    append(dhcp("alpha-init-old-late-1360", 1360, "REQUEST", "server-old", RELAY_A,
                ALPHA_MAC, "client-alpha-cid-old", 1007, client_state="INIT-REBOOT",
                requested_ip="10.0.0.21", lease_id="lease-a-alpha-1", lease_generation=1))
    append(dhcp("alpha-renew-new-1380", 1380, "REQUEST", "server-new", RELAY_A,
                ALPHA_MAC, "client-alpha-cid-old", 1008, client_state="RENEW",
                ciaddr="10.0.0.21", lease_id="lease-a-alpha-1", lease_generation=1))

    append(dhcp("macchange-discover-1400", 1400, "DISCOVER", "server-new", RELAY_A,
                MAC_CHANGE_MAC, "client-mac-cid-new", 7001, requested_ip="10.0.0.22",
                offer_id="offer-macchange-22", lease_id="lease-a-macchange-1"))
    append(dhcp("macchange-request-new-1410", 1410, "REQUEST", "server-new", RELAY_A,
                MAC_CHANGE_MAC, "client-mac-cid-new", 7001, client_state="INIT",
                requested_ip="10.0.0.22", offer_id="offer-macchange-22",
                lease_id="lease-a-macchange-1", lease_generation=2))
    append(dhcp("macchange-old-cid-renew-1420", 1420, "REQUEST", "server-new", RELAY_A,
                MAC_CHANGE_MAC, "client-mac-cid-old", 7002, client_state="RENEW",
                ciaddr="10.0.0.22", lease_id="lease-a-macchange-1", lease_generation=1))

    append(dhcp("beta-b-renew-1430", 1430, "REQUEST", "server-b", RELAY_B, BETA_MAC,
                "client-beta-cid-b", 2002, client_state="RENEW", ciaddr="10.0.0.20",
                lease_id="lease-b-beta-20", lease_generation=1))
    append(dhcp("gamma-b-discover-1440", 1440, "DISCOVER", "server-b", RELAY_B,
                GAMMA_MAC, "client-gamma-cid-b", 5001, requested_ip="10.0.0.25",
                offer_id="offer-gamma-b-25", lease_id="lease-b-gamma-25"))
    append(dhcp("gamma-b-request-1450", 1450, "REQUEST", "server-b", RELAY_B,
                GAMMA_MAC, "client-gamma-cid-b", 5001, client_state="INIT",
                requested_ip="10.0.0.25", offer_id="offer-gamma-b-25",
                lease_id="lease-b-gamma-25", lease_generation=1))

    append(dhcp("rho-discover-1460", 1460, "DISCOVER", "server-new", RELAY_A,
                "aa:bb:cc:00:00:10", "client-rho-cid", 6001, requested_ip="10.0.0.26",
                offer_id="offer-rho-26", lease_id="lease-rho-26"))
    append(event("rho-probe-1461", 1461, "probe", relay_id="relay-a",
                relay_address="172.16.0.1", giaddr="10.0.0.1", circuit_id="ETH/1",
                remote_id="remote-a", mac="aa:bb:cc:00:00:10",
                client_id="client-rho-cid", address="10.0.0.26",
                result="NO_CONFLICT", probe_id="probe-rho-26"))
    append(event("sigma-probe-1462", 1462, "probe", relay_id="relay-a",
                relay_address="172.16.0.1", giaddr="10.0.0.1", circuit_id="ETH/1",
                remote_id="remote-a", mac="aa:bb:cc:00:00:11",
                client_id="client-sigma-cid", address="10.0.0.26",
                result="NO_CONFLICT", probe_id="probe-sigma-26"))
    append(dhcp("sigma-discover-old-1463", 1463, "DISCOVER", "server-old", RELAY_A,
                "aa:bb:cc:00:00:11", "client-sigma-cid", 6002, requested_ip="10.0.0.26",
                offer_id="offer-sigma-old-26", lease_id="lease-sigma-old-26"))
    append(dhcp("sigma-request-old-1464", 1464, "REQUEST", "server-old", RELAY_A,
                "aa:bb:cc:00:00:11", "client-sigma-cid", 6002, client_state="INIT",
                requested_ip="10.0.0.26", offer_id="offer-sigma-old-26",
                lease_id="lease-sigma-old-26", lease_generation=1))
    append(dhcp("sigma-discover-new-1465", 1465, "DISCOVER", "server-new", RELAY_A,
                "aa:bb:cc:00:00:11", "client-sigma-cid", 6003, requested_ip="10.0.0.27",
                offer_id="offer-sigma-new-27", lease_id="lease-sigma-27"))
    append(dhcp("sigma-request-new-1466", 1466, "REQUEST", "server-new", RELAY_A,
                "aa:bb:cc:00:00:11", "client-sigma-cid", 6003, client_state="INIT",
                requested_ip="10.0.0.27", offer_id="offer-sigma-new-27",
                lease_id="lease-sigma-27", lease_generation=1))
    append(dhcp("rho-request-1470", 1470, "REQUEST", "server-new", RELAY_A,
                "aa:bb:cc:00:00:10", "client-rho-cid", 6001, client_state="INIT",
                requested_ip="10.0.0.26", offer_id="offer-rho-26",
                lease_id="lease-rho-26", lease_generation=1))

    append(dhcp("tau-discover-1500", 1500, "DISCOVER", "server-new", RELAY_A,
                "aa:bb:cc:00:00:12", "client-tau-cid", 6101, requested_ip="10.0.0.28",
                offer_id="offer-tau-28", lease_id="lease-tau-28"))
    append(dhcp("tau-request-1501", 1501, "REQUEST", "server-new", RELAY_A,
                "aa:bb:cc:00:00:12", "client-tau-cid", 6101, client_state="INIT",
                requested_ip="10.0.0.28", offer_id="offer-tau-28",
                lease_id="lease-tau-28", lease_generation=1))
    append(event("tau-probe-conflict-1510", 1510, "probe", relay_id="relay-a",
                relay_address="172.16.0.1", giaddr="10.0.0.1", circuit_id="ETH/1",
                remote_id="remote-a", mac="aa:bb:cc:00:00:12", client_id="client-tau-cid",
                address="10.0.0.28", result="CONFLICT", observed_mac="aa:bb:cc:00:00:ff",
                probe_id="probe-tau-conflict", offer_id="offer-tau-28"))
    append(dhcp("tau-decline-1520", 1520, "DECLINE", "server-new", RELAY_A,
                "aa:bb:cc:00:00:12", "client-tau-cid", 6101, requested_ip="10.0.0.28",
                lease_id="lease-tau-28", lease_generation=1))
    append(dhcp("epsilon-discover-old-1530", 1530, "DISCOVER", "server-old", RELAY_A,
                "aa:bb:cc:00:00:13", "client-epsilon-cid", 6201, requested_ip="10.0.0.28",
                offer_id="offer-epsilon-old-28", lease_id="lease-epsilon-old-28"))
    append(dhcp("epsilon-request-old-1531", 1531, "REQUEST", "server-old", RELAY_A,
                "aa:bb:cc:00:00:13", "client-epsilon-cid", 6201, client_state="INIT",
                requested_ip="10.0.0.28", offer_id="offer-epsilon-old-28",
                lease_id="lease-epsilon-old-28", lease_generation=1))
    append(dhcp("epsilon-discover-new-1540", 1540, "DISCOVER", "server-new", RELAY_A,
                "aa:bb:cc:00:00:13", "client-epsilon-cid", 6202, requested_ip="10.0.0.29",
                offer_id="offer-epsilon-new-29", lease_id="lease-epsilon-29"))
    append(dhcp("epsilon-request-new-1541", 1541, "REQUEST", "server-new", RELAY_A,
                "aa:bb:cc:00:00:13", "client-epsilon-cid", 6202, client_state="INIT",
                requested_ip="10.0.0.29", offer_id="offer-epsilon-new-29",
                lease_id="lease-epsilon-29", lease_generation=1))

    append(dhcp("gamma-decline-reservation-1600", 1600, "DECLINE", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4002, requested_ip="10.0.0.20"))
    append(dhcp("gamma-decline-alpha-21-1610", 1610, "DECLINE", "server-new", RELAY_A,
                GAMMA_MAC, "client-gamma-cid-a", 4002, requested_ip="10.0.0.21"))
    append(dhcp("bg-c-renew-1700", 1700, "REQUEST", "server-c", RELAY_C,
                "aa:bb:cc:00:01:02", "client-c-02", 3002, client_state="RENEW",
                ciaddr="192.168.10.11", lease_id="lease-c-02", lease_generation=1))
    append(event("sync-old-gamma-1690", 1690, "sync_batch", server_id="server-old",
                link_id="link-a", cursor=25, records=[{
                    "lease_id": "lease-gamma-20", "link_id": "link-a", "address": "10.0.0.20",
                    "mac": GAMMA_MAC, "client_id": "client-gamma-cid-a", "state": "ACTIVE",
                    "generation": 1, "revision": 1, "owner_server_id": "server-new",
                }]))
    append(dhcp("beta-release-old-wrong-1700", 1700, "RELEASE", "server-old", RELAY_A,
                BETA_MAC, "client-beta-cid-a", 2101, ciaddr="10.0.0.20",
                lease_id="res-a-beta-20"))
    append(dhcp("beta-release-new-reservation-1710", 1710, "RELEASE", "server-new", RELAY_A,
                BETA_MAC, "client-beta-cid-a", 2102, ciaddr="10.0.0.20",
                lease_id="res-a-beta-20"))
    append(dhcp("rho-release-new-1720", 1720, "RELEASE", "server-new", RELAY_A,
                "aa:bb:cc:00:00:10", "client-rho-cid", 6001, ciaddr="10.0.0.26",
                lease_id="lease-rho-26", lease_generation=1))
    append(dhcp("c-new-discover-1750", 1750, "DISCOVER", "server-c", RELAY_C,
                "aa:bb:cc:00:01:20", "client-c-new", 3201, requested_ip="192.168.10.18",
                offer_id="offer-c-new-18", lease_id="lease-c-new-18"))
    append(dhcp("c-new-request-1751", 1751, "REQUEST", "server-c", RELAY_C,
                "aa:bb:cc:00:01:20", "client-c-new", 3201, client_state="INIT",
                requested_ip="192.168.10.18", offer_id="offer-c-new-18",
                lease_id="lease-c-new-18", lease_generation=1))
    append(dhcp("expiry-renew-1750", 1750, "REQUEST", "server-new", RELAY_A,
                EXPIRY_MAC, "client-expiry-cid", 1202, client_state="RENEW",
                ciaddr="10.0.0.23", lease_id="lease-a-expiry-1", lease_generation=1))
    append(dhcp("c-new-release-1800", 1800, "RELEASE", "server-c", RELAY_C,
                "aa:bb:cc:00:01:20", "client-c-new", 3201, ciaddr="192.168.10.18",
                lease_id="lease-c-new-18", lease_generation=1))
    append(event("expiry-old-stale-1900", 1900, "expire_leases",
                server_id="server-old", link_id="link-a",
                lease_id="lease-a-expiry-1", expected_revision=12, expected_generation=1))

    for index in range(3):
        append(dhcp(
            f"zeta-nak-{2000 + index}", 2000 + index, "REQUEST", "server-new", RELAY_A,
            "aa:bb:cc:00:00:99", "client-zeta-cid", 9000 + index,
            client_state="INIT-REBOOT", requested_ip="10.0.0.99",
        ))
    append(dhcp("zeta-request-old-2010", 2010, "REQUEST", "server-old", RELAY_A,
                "aa:bb:cc:00:00:99", "client-zeta-cid", 9003,
                client_state="INIT-REBOOT", requested_ip="10.0.0.99"))
    append(dhcp("bg-c-renew-2000", 2000, "REQUEST", "server-c", RELAY_C,
                "aa:bb:cc:00:01:03", "client-c-03", 3003, client_state="RENEW",
                ciaddr="192.168.10.12", lease_id="lease-c-03", lease_generation=1))
    append(event("expiry-current-reclaim-5400", 5400, "expire_leases",
                lease_id="lease-a-expiry-1", expected_revision=13))
    append(event("final-reconcile-5401", 5401, "reconcile", link_id="link-a"))
    return events


def build_incident_script() -> dict[str, Any]:
    return {
        "schema": "dhcpv4-lease-rebind-script/1",
        "bootstrap": build_incident_bootstrap(),
        "events": build_incident_events(),
    }


def run_safe_script(script: Mapping[str, Any] | dict[str, Any]) -> tuple[SafeDhcpAuthority, list[Any]]:
    authority = SafeDhcpAuthority.from_bootstrap(script["bootstrap"])
    outcomes = [authority.handle(event) for event in script["events"]]
    return authority, outcomes


def run_incident_scenario(quick: bool = False) -> dict[str, Any]:
    script = build_incident_script()
    safe, outcomes = run_safe_script(script)
    safe_violations = safe.audit_invariants()
    naive = NaiveDhcpCluster(script["bootstrap"])
    naive_outcomes = [naive.handle(event) for event in script["events"]]
    nak_storm = run_naive_nak_storm()
    checks = verify_incident(safe, outcomes, safe_violations, naive, nak_storm, quick=quick)
    passed = all(check.passed for check in checks) and not safe_violations
    outcome_by_id = {outcome.event_id: outcome for outcome in outcomes}
    return {
        "schema": "dhcpv4-lease-rebind-incident/1",
        "passed": passed,
        "quick": quick,
        "checks": [check.to_dict() for check in checks],
        "safe": {
            "counts": safe.counts(),
            "counters": dict(safe.counters),
            "memory": safe.memory_report(),
            "handoffs": safe.handoffs,
            "blocked_hazards": safe.blocked_hazards,
            "invariant_violations": safe_violations,
            "outcomes": [outcome.to_dict() for outcome in outcomes],
            "state": safe.export_state(),
        },
        "naive_negative_control": {
            "reproduced": (
                all(
                    code in set(naive.violation_codes) | set(nak_storm["violation_codes"])
                    for code in EXPECTED_NAIVE_CODES
                )
                and nak_storm["reproduced"]
            ),
            "expected_codes": EXPECTED_NAIVE_CODES,
            "observed_codes": sorted(set(naive.violation_codes) | set(nak_storm["violation_codes"])),
            "violation_count": len(naive.violations) + len(nak_storm["violations"]),
            "violations": naive.violations,
            "nak_storm": nak_storm,
            "outcomes": naive_outcomes,
        },
    }

EXPECTED_NAIVE_CODES = [
    "DUPLICATE_ADDRESS_OWNERSHIP",
    "REUSED_RELAY_LABEL_CROSS_LINK",
    "MAC_CLIENT_ID_DUAL_BINDING",
    "LOST_AUTHORITY_SERVER_STILL_SERVING",
    "DECLINE_STALE_SERVER_REOFFER",
    "RELEASE_WRONG_SERVER_DELETED_NEW_LEASE",
    "EXPIRY_FENCED_SERVER_RECLAIMS_STALE_VIEW",
    "NAK_STORM_FROM_MULTIPLE_UNAUTHORITATIVE_SERVERS",
]
