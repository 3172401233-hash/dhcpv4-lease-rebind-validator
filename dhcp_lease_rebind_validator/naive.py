from __future__ import annotations

import ipaddress
from typing import Any, Mapping

from .identity import normalize_ip, normalize_mac


class NaiveDhcpCluster:
    """Unsafe reference cluster that reproduces the described race failures."""

    def __init__(self, bootstrap: Mapping[str, Any]):
        self.bootstrap = bootstrap
        self.relay_bindings = list(bootstrap.get("relay_bindings", []))
        self.pools = {item["pool_id"]: item for item in bootstrap.get("pools", [])}
        self.servers: dict[str, dict[str, Any]] = {}
        for server in bootstrap.get("servers", []):
            self.servers[server["server_id"]] = {
                "info": server,
                "leases": {},
                "offers": {},
                "reservations": {},
                "leases_by_ip": {},
                "reservations_by_ip": {},
                "declined_ips": set(),
            }
        self.authority_by_link = {
            item["link_id"]: item["server_id"]
            for item in bootstrap.get("authorities", [])
        }
        for reservation in bootstrap.get("reservations", []):
            link_id = reservation["link_id"]
            server_id = self.authority_by_link.get(link_id, next(iter(self.servers)))
            database = self.servers[server_id]
            database["reservations"][reservation["reservation_id"]] = dict(reservation)
            database["reservations_by_ip"][reservation["address"]] = reservation["reservation_id"]
        for lease in bootstrap.get("leases", []):
            server_id = lease.get("owner_server_id") or self.authority_by_link.get(
                lease["link_id"], next(iter(self.servers))
            )
            database = self.servers[server_id]
            record = dict(lease)
            database["leases"][lease["lease_id"]] = record
            database["leases_by_ip"][lease["address"]] = lease["lease_id"]
        self.probe_records: list[dict[str, Any]] = []
        self.outcomes: list[dict[str, Any]] = []
        self.violations: list[dict[str, Any]] = []
        self.declined_addresses: set[tuple[str, str]] = set()
        self.decline_servers: dict[tuple[str, str], set[str]] = {}

    def violate(self, code: str, event_id: str, **details: Any) -> None:
        record = {"code": code, "event_id": event_id, **details}
        self.violations.append(record)

    @property
    def violation_codes(self) -> list[str]:
        return [item["code"] for item in self.violations]

    def handle(self, event: Mapping[str, Any]) -> dict[str, Any]:
        event_id = str(event.get("event_id") or f"naive-{len(self.outcomes) + 1}")
        at = float(event.get("at", 0.0))
        event_type = str(event.get("type", "message"))
        if event_type == "authority_commit":
            if event.get("new_server_id"):
                self.authority_by_link[event["link_id"]] = event["new_server_id"]
            return self._result(event_id, at, True, "NAIVE_AUTHORITY_COMMIT_IGNORED_FENCE")
        if event_type == "authority_prepare":
            return self._result(event_id, at, True, "NAIVE_PREPARE_IGNORED")
        if event_type == "sync_progress":
            return self._result(event_id, at, True, "NAIVE_SYNC_PROGRESS_RECORDED")
        if event_type == "sync_batch":
            return self._apply_sync_batch(event_id, at, event)
        if event_type in ("probe", "probe_result"):
            self.probe_records.append(dict(event))
            return self._result(event_id, at, True, "NAIVE_PROBE_LOGGED_NOT_BOUND")
        if event_type == "expire_leases":
            return self._naive_expire(event_id, at, event)
        if event_type != "message":
            return self._result(event_id, at, True, "NAIVE_CONTROL_IGNORED", event_type=event_type)
        return self._handle_message(event_id, at, event)

    @staticmethod
    def _result(
        event_id: str, at: float, accepted: bool, code: str, **fields: Any
    ) -> dict[str, Any]:
        result = {
            "event_id": event_id,
            "at": at,
            "accepted": accepted,
            "code": code,
            "response_type": None,
            "response_ip": None,
            "server_id": None,
            "link_id": None,
            "lease_id": None,
            "offer_id": None,
        }
        result.update(fields)
        return result

    def _resolve_relay(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        giaddr = str(event.get("giaddr") or "")
        circuit_id = str(event.get("circuit_id") or "")
        if giaddr and circuit_id:
            for binding in self.relay_bindings:
                if binding["giaddr"] == giaddr and binding["circuit_id"] == circuit_id:
                    return binding
        relay_id = event.get("relay_id")
        if relay_id:
            for binding in self.relay_bindings:
                if binding["relay_id"] == relay_id:
                    return binding
        return self.relay_bindings[0] if self.relay_bindings else None

    def _database(self, event: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        server_id = str(event.get("server_id") or next(iter(self.servers)))
        return server_id, self.servers[server_id]

    def _global_address_owners(self, address: str) -> list[dict[str, Any]]:
        owners: list[dict[str, Any]] = []
        for server_id, database in self.servers.items():
            for lease_id, lease in database["leases"].items():
                if lease.get("address") == address and lease.get("state", "ACTIVE") == "ACTIVE":
                    owners.append({"server_id": server_id, "kind": "LEASE", "id": lease_id, **lease})
            for reservation_id, reservation in database["reservations"].items():
                if reservation.get("address") == address and reservation.get("active", True):
                    owners.append({"server_id": server_id, "kind": "RESERVATION", "id": reservation_id, **reservation})
        return owners

    def _check_conflict(self, event_id: str, link_id: str, address: str) -> None:
        owners = self._global_address_owners(address)
        active_owners = [item for item in owners if item.get("state", "ACTIVE") == "ACTIVE"]
        by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for owner in active_owners:
            key = (owner.get("link_id", link_id), address)
            by_key.setdefault(key, []).append(owner)
        for key, records in by_key.items():
            if len(records) > 1:
                self.violate(
                    "DUPLICATE_ADDRESS_OWNERSHIP", event_id,
                    link_id=key[0], address=address,
                    owners=[{"server": item["server_id"], "kind": item["kind"], "id": item["id"]} for item in records],
                )

    def _allocate(self, database: dict[str, Any], pool: Mapping[str, Any], event: Mapping[str, Any]) -> str:
        requested = event.get("requested_ip") or event.get("ciaddr")
        if requested:
            return normalize_ip(str(requested))
        start = int(ipaddress.ip_address(pool["start_ip"]))
        end = int(ipaddress.ip_address(pool["end_ip"]))
        for value in range(start, end + 1):
            address = str(ipaddress.ip_address(value))
            if address not in database["leases_by_ip"] and address not in database["reservations_by_ip"]:
                return address
        return pool["start_ip"]

    def _apply_sync_batch(self, event_id: str, at: float, event: Mapping[str, Any]) -> dict[str, Any]:
        server_id = str(event["server_id"])
        database = self.servers[server_id]
        for record in event.get("records", []):
            record_copy = dict(record)
            database["leases"][record_copy["lease_id"]] = record_copy
            database["leases_by_ip"][record_copy["address"]] = record_copy["lease_id"]
            self.violate(
                "REPLICATED_RECORD_MUTATES_WRONG_SERVER_VIEW", event_id,
                server_id=server_id, lease_id=record_copy["lease_id"],
                address=record_copy["address"],
            )
        return self._result(event_id, at, True, "NAIVE_SYNC_BATCH_APPLIED", server_id=server_id)

    def _naive_expire(self, event_id: str, at: float, event: Mapping[str, Any]) -> dict[str, Any]:
        lease_id = event.get("lease_id")
        if not lease_id:
            return self._result(event_id, at, True, "NAIVE_SWEEP_NO_FENCING")
        requested_server = event.get("server_id")
        server_items = (
            [(str(requested_server), self.servers[str(requested_server)])]
            if requested_server and requested_server in self.servers
            else list(self.servers.items())
        )
        link_id = event.get("link_id")
        for server_id, database in server_items:
            lease = database["leases"].get(str(lease_id))
            if lease is not None:
                current_authority = self.authority_by_link.get(lease.get("link_id") or link_id or "")
                if current_authority and server_id != current_authority:
                    self.violate(
                        "EXPIRY_FENCED_SERVER_RECLAIMS_STALE_VIEW", event_id,
                        server_id=server_id, current_authority=current_authority,
                        lease_id=lease_id, address=lease.get("address"),
                    )
                if event.get("expected_revision") is not None and int(event["expected_revision"]) != lease.get("revision", 1):
                    self.violate(
                        "EXPIRY_IGNORES_REVISION_AND_RECLAIMS_NEW_BINDING", event_id,
                        server_id=server_id, lease_id=lease_id,
                        expected_revision=event["expected_revision"], current_revision=lease.get("revision"),
                    )
                lease["state"] = "EXPIRED"
                database["leases_by_ip"].pop(lease["address"], None)
                return self._result(
                    event_id, at, True, "NAIVE_EXPIRY_APPLIED_BY_ID_ONLY",
                    server_id=server_id, lease_id=lease_id, response_ip=lease["address"],
                )
        return self._result(event_id, at, False, "NAIVE_EXPIRY_TARGET_MISSING")

    def _handle_message(self, event_id: str, at: float, event: Mapping[str, Any]) -> dict[str, Any]:
        relay = self._resolve_relay(event)
        server_id, database = self._database(event)
        link_id = relay["link_id"] if relay else event.get("link_id")
        pool = self.pools.get(relay["pool_id"]) if relay else None
        event_relay_id = event.get("relay_id")
        if event_relay_id and relay and event_relay_id != relay["relay_id"]:
            self.violate(
                "REUSED_RELAY_LABEL_CROSS_LINK", event_id,
                observed_relay_id=event_relay_id, resolved_relay_id=relay["relay_id"],
                resolved_link=relay["link_id"], giaddr=event.get("giaddr"),
                circuit_id=event.get("circuit_id"),
            )
        current_authority = self.authority_by_link.get(link_id)
        message_type = event["message_type"]
        if current_authority and server_id != current_authority and message_type in {
            "REQUEST", "DECLINE", "RELEASE"
        }:
            self.violate(
                "LOST_AUTHORITY_SERVER_STILL_SERVING", event_id,
                link_id=link_id, server_id=server_id, current_authority=current_authority,
                message_type=message_type,
            )
        if message_type == "DISCOVER":
            return self._handle_discover(event_id, at, event, database, link_id, pool)
        if message_type == "REQUEST":
            return self._handle_request(event_id, at, event, database, link_id, pool)
        if message_type == "DECLINE":
            return self._handle_decline(event_id, at, event, database, link_id)
        if message_type == "RELEASE":
            return self._handle_release(event_id, at, event, database, link_id)
        return self._result(event_id, at, False, "NAIVE_UNKNOWN_MESSAGE")

    def _handle_discover(
        self, event_id: str, at: float, event: Mapping[str, Any], database: dict[str, Any],
        link_id: str | None, pool: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        if pool is None:
            return self._result(event_id, at, False, "NAIVE_NO_POOL")
        address = self._allocate(database, pool, event)
        offer_id = str(event.get("offer_id") or f"naive-offer-{event_id}")
        offer = {
            "offer_id": offer_id, "address": address, "mac": event.get("mac"),
            "client_id": event.get("client_id"), "xid": event.get("xid"),
            "at": at, "state": "OPEN", "link_id": link_id,
        }
        database["offers"][offer_id] = offer
        self._check_conflict(event_id, link_id or "", address)
        declined_key = (link_id or "", address)
        decline_servers = self.decline_servers.get(declined_key, set())
        if address in database["declined_ips"] or (
            declined_key in self.declined_addresses and event.get("server_id") not in decline_servers
        ):
            self.violate(
                "DECLINE_STALE_SERVER_REOFFER", event_id, address=address,
                server_id=event.get("server_id"),
            )
        if event.get("mac") and event.get("client_id"):
            for other_server_id, other_database in self.servers.items():
                for lease in other_database["leases"].values():
                    if (
                        lease.get("link_id") == link_id
                        and lease.get("mac") == event["mac"]
                        and lease.get("client_id") != event["client_id"]
                        and lease.get("state") == "ACTIVE"
                    ):
                        self.violate(
                            "MAC_CLIENT_ID_DUAL_BINDING", event_id,
                            link_id=link_id, mac=event["mac"],
                            old_server=other_server_id,
                            old_client_id=lease.get("client_id"),
                            new_client_id=event["client_id"],
                            address=lease.get("address"),
                        )
        result = self._result(
            event_id, at, True, "NAIVE_OFFER_CREATED", response_type="OFFER",
            response_ip=address, server_id=event.get("server_id"), link_id=link_id,
            offer_id=offer_id,
        )
        self.outcomes.append(result)
        return result

    def _handle_request(
        self, event_id: str, at: float, event: Mapping[str, Any], database: dict[str, Any],
        link_id: str | None, pool: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        offer_id = event.get("offer_id")
        if offer_id and str(offer_id) in database["offers"]:
            offer = database["offers"][str(offer_id)]
            address = offer["address"]
            lease_id = str(event.get("lease_id") or f"naive-lease-{offer_id}")
            lease = {
                "lease_id": lease_id, "link_id": link_id, "address": address,
                "mac": event.get("mac"), "client_id": event.get("client_id"),
                "state": "ACTIVE", "generation": int(event.get("generation") or 1),
                "revision": int(event.get("revision") or 1), "committed_at": at,
                "owner_server_id": event.get("server_id"),
            }
            database["leases"][lease_id] = lease
            database["leases_by_ip"][address] = lease_id
            offer["state"] = "ACCEPTED"
            self._check_conflict(event_id, link_id or "", address)
            result = self._result(
                event_id, at, True, "NAIVE_ACK_NEW_LEASE", response_type="ACK",
                response_ip=address, server_id=event.get("server_id"),
                link_id=link_id, lease_id=lease_id, offer_id=offer_id,
                generation=lease["generation"],
            )
            self.outcomes.append(result)
            return result
        target = normalize_ip(str(event.get("requested_ip") or event.get("ciaddr") or ""))
        lease_id = event.get("lease_id") or database["leases_by_ip"].get(target)
        lease = database["leases"].get(str(lease_id)) if lease_id else None
        if lease is not None:
            if event.get("lease_generation") is not None and int(event["lease_generation"]) != int(lease.get("generation", 1)):
                self.violate(
                    "STALE_GENERATION_ACCEPTED", event_id, lease_id=lease.get("lease_id"),
                    expected=event["lease_generation"], current=lease.get("generation"),
                )
            lease["state"] = "ACTIVE"
            lease["renewal_count"] = int(lease.get("renewal_count", 0)) + 1
            lease["revision"] = int(lease.get("revision", 1)) + 1
            result = self._result(
                event_id, at, True, "NAIVE_ACK_RENEWED", response_type="ACK",
                response_ip=lease["address"], server_id=event.get("server_id"),
                link_id=lease.get("link_id"), lease_id=lease["lease_id"],
                generation=lease.get("generation"), revision=lease["revision"],
            )
            self.outcomes.append(result)
            return result
        if pool is not None and self._in_pool(target, pool):
            lease_id = str(event.get("lease_id") or f"naive-request-lease-{event_id}")
            lease = {
                "lease_id": lease_id, "link_id": link_id, "address": target,
                "mac": event.get("mac"), "client_id": event.get("client_id"),
                "state": "ACTIVE", "generation": 1, "revision": 1,
                "committed_at": at, "owner_server_id": event.get("server_id"),
            }
            database["leases"][lease_id] = lease
            database["leases_by_ip"][target] = lease_id
            self._check_conflict(event_id, link_id or "", target)
            result = self._result(
                event_id, at, True, "NAIVE_ACK_REQUESTED_ADDRESS", response_type="ACK",
                response_ip=target, server_id=event.get("server_id"), link_id=link_id,
                lease_id=lease_id, generation=1,
            )
            self.outcomes.append(result)
            return result
        result = self._result(
            event_id, at, False, "NAIVE_NAK_NO_BINDING", response_type="NAK",
            response_ip=target, server_id=event.get("server_id"), link_id=link_id,
        )
        self.outcomes.append(result)
        return result

    @staticmethod
    def _in_pool(address: str, pool: Mapping[str, Any]) -> bool:
        import ipaddress

        value = ipaddress.ip_address(address)
        return ipaddress.ip_address(pool["start_ip"]) <= value <= ipaddress.ip_address(pool["end_ip"])

    def _handle_decline(
        self, event_id: str, at: float, event: Mapping[str, Any], database: dict[str, Any],
        link_id: str | None,
    ) -> dict[str, Any]:
        address = normalize_ip(str(event.get("requested_ip") or event.get("assigned_ip") or event.get("ciaddr") or ""))
        lease_id = event.get("lease_id") or database["leases_by_ip"].get(address)
        lease = database["leases"].get(str(lease_id)) if lease_id else None
        if lease is not None:
            lease["state"] = "DECLINED"
            database["declined_ips"].add(address)
            key = (link_id or lease.get("link_id") or "", address)
            self.declined_addresses.add(key)
            self.decline_servers.setdefault(key, set()).add(str(event.get("server_id") or ""))
            result = self._result(
                event_id, at, True, "NAIVE_DECLINE_APPLIED_BY_ADDRESS",
                server_id=event.get("server_id"), link_id=link_id,
                lease_id=lease["lease_id"], response_ip=address,
            )
        else:
            database["declined_ips"].add(address)
            result = self._result(
                event_id, at, True, "NAIVE_DECLINE_RECORDED_WITHOUT_LEASE",
                server_id=event.get("server_id"), link_id=link_id, response_ip=address,
            )
        self.outcomes.append(result)
        return result

    def _handle_release(
        self, event_id: str, at: float, event: Mapping[str, Any], database: dict[str, Any],
        link_id: str | None,
    ) -> dict[str, Any]:
        address = normalize_ip(str(event.get("ciaddr") or event.get("requested_ip") or event.get("assigned_ip") or ""))
        by_address = database["leases_by_ip"].get(address)
        requested_lease_id = event.get("lease_id")
        lease_id = by_address or requested_lease_id
        lease = database["leases"].get(str(lease_id)) if lease_id else None
        if lease is not None:
            if requested_lease_id and by_address and str(requested_lease_id) != str(by_address):
                self.violate(
                    "RELEASE_WRONG_SERVER_DELETED_NEW_LEASE", event_id,
                    address=address, requested_lease_id=requested_lease_id,
                    deleted_lease_id=lease["lease_id"], server_id=event.get("server_id"),
                )
            lease["state"] = "RELEASED"
            database["leases"].pop(lease["lease_id"], None)
            database["leases_by_ip"].pop(address, None)
            result = self._result(
                event_id, at, True, "NAIVE_RELEASE_APPLIED_BY_ADDRESS",
                server_id=event.get("server_id"), link_id=link_id,
                lease_id=lease["lease_id"], response_ip=address,
            )
        elif requested_lease_id and requested_lease_id in database["reservations"]:
            reservation = database["reservations"][str(requested_lease_id)]
            reservation["active"] = False
            database["reservations_by_ip"].pop(address, None)
            result = self._result(
                event_id, at, True, "NAIVE_RESERVATION_RELEASED",
                server_id=event.get("server_id"), link_id=link_id,
                lease_id=str(requested_lease_id), response_ip=address,
            )
        else:
            result = self._result(
                event_id, at, False, "NAIVE_RELEASE_NO_MATCH",
                server_id=event.get("server_id"), link_id=link_id, response_ip=address,
            )
        self.outcomes.append(result)
        return result


def run_naive_nak_storm() -> dict[str, Any]:
    bootstrap = {
        "relay_bindings": [
            {"relay_id": "relay-storm", "tenant_id": "t", "network_id": "n", "link_id": "link-storm",
             "relay_address": "172.30.0.1", "giaddr": "10.30.0.1", "circuit_id": "eth0",
             "remote_id": "r", "segment": "10.30.0.0/24", "pool_id": "pool-storm"}
        ],
        "pools": [
            {"pool_id": "pool-storm", "tenant_id": "t", "network_id": "n", "link_id": "link-storm",
             "cidr": "10.30.0.0/24", "gateway": "10.30.0.1", "start_ip": "10.30.0.10", "end_ip": "10.30.0.20",
             "static_reserved": []}
        ],
        "servers": [
            {"server_id": "server-a", "address": "10.255.0.1"},
            {"server_id": "server-b", "address": "10.255.0.2"},
            {"server_id": "server-c", "address": "10.255.0.3"},
        ],
        "authorities": [{"link_id": "link-storm", "server_id": "server-a", "epoch": 1}],
        "reservations": [],
        "leases": [],
    }
    cluster = NaiveDhcpCluster(bootstrap)
    naks = 0
    for attempt in range(5):
        for server_id in ("server-a", "server-b", "server-c"):
            result = cluster.handle({
                "event_id": f"storm-{attempt}-{server_id}", "at": 3000 + attempt,
                "type": "message", "message_type": "REQUEST", "server_id": server_id,
                "relay_id": "relay-storm", "giaddr": "10.30.0.1", "circuit_id": "eth0",
                "mac": "aa:bb:cc:00:00:99", "client_id": "storm-client",
                "xid": 9000 + attempt, "client_state": "INIT-REBOOT",
                "requested_ip": "10.30.0.99",
            })
            if result.get("response_type") == "NAK":
                naks += 1
    cluster.violate("NAK_STORM_FROM_MULTIPLE_UNAUTHORITATIVE_SERVERS", "storm", nak_count=naks)
    return {
        "reproduced": naks >= 10,
        "nak_count": naks,
        "violation_codes": cluster.violation_codes,
        "violations": cluster.violations,
    }
