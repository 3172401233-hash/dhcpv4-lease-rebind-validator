from __future__ import annotations

import dataclasses
from collections import defaultdict
from typing import Any, Mapping

from .bounded import BoundedMap, BoundedRing
from .config import ValidatorConfig
from .errors import ConfigurationError
from .identity import (
    address_key,
    client_identity_key,
    ip_in_cidr,
    iter_ip_range,
    link_mac_key,
    normalize_client_id,
    normalize_ip,
    normalize_mac,
)
from .models import (
    ACK,
    AUTH_ACTIVE,
    AUTH_SYNCING,
    CLAIM_DECLINED,
    CLAIM_LEASED,
    CLAIM_OFFERED,
    CLAIM_RESERVED,
    DECLINE,
    DISCOVER,
    LEASE_ACTIVE,
    LEASE_DECLINED,
    LEASE_EXPIRED,
    LEASE_RELEASED,
    LEASE_SUPERSEDED,
    NAK,
    OFFER,
    OFFER_ACCEPTED,
    OFFER_DECLINED,
    OFFER_EXPIRED,
    OFFER_OPEN,
    PROBE_CONFLICT,
    PROBE_NO_CONFLICT,
    RELEASE,
    REQUEST,
    SERVER_ACTIVE,
    SERVER_FENCED,
    SERVER_RECOVERING,
    SYNC_CURRENT,
    SYNC_FENCED,
    AddressClaim,
    AddressPool,
    AuthorityState,
    Lease,
    Offer,
    Outcome,
    ProbeRecord,
    RelayBinding,
    Reservation,
    ServerState,
    SyncState,
)

BLOCKING_CLAIM_STATES = {
    CLAIM_RESERVED,
    CLAIM_OFFERED,
    CLAIM_LEASED,
    CLAIM_DECLINED,
}
CLOSED_LEASE_STATES = {
    LEASE_DECLINED,
    LEASE_RELEASED,
    LEASE_EXPIRED,
    LEASE_SUPERSEDED,
}


class SafeDhcpAuthority:
    """Event-sourced reference implementation of a fenced DHCP authority."""

    def __init__(self, config: ValidatorConfig | None = None):
        self.config = config or ValidatorConfig()
        self.config.validate()
        self.relay_bindings = BoundedMap(
            "relay_bindings", self.config.max_relay_bindings,
            self.config.relay_binding_bytes,
        )
        self.pools = BoundedMap(
            "address_pools", self.config.max_relay_bindings,
            self.config.relay_binding_bytes,
        )
        self.servers = BoundedMap(
            "servers", self.config.max_servers, self.config.server_bytes
        )
        self.authorities = BoundedMap(
            "authorities", self.config.max_authorities, self.config.authority_bytes
        )
        self.reservations = BoundedMap(
            "reservations", self.config.max_reservations, self.config.reservation_bytes
        )
        self.leases = BoundedMap(
            "leases", self.config.max_leases, self.config.lease_bytes
        )
        self.offers = BoundedMap(
            "offers", self.config.max_offers, self.config.offer_bytes
        )
        self.probes = BoundedMap(
            "probe_records", self.config.max_probe_records, self.config.probe_bytes
        )
        self.sync_states = BoundedMap(
            "server_sync_states", self.config.max_sync_states,
            self.config.sync_state_bytes,
        )
        self.address_claims = BoundedMap(
            "address_claims", self.config.max_address_claims,
            self.config.address_claim_bytes,
        )
        self.nak_cooldowns = BoundedMap(
            "nak_cooldowns", self.config.max_nak_cooldowns,
            self.config.nak_cooldown_bytes,
        )
        self.audit_events = BoundedRing(
            "audit_events", self.config.max_audit_events, self.config.audit_bytes
        )
        self.latency_samples = BoundedRing(
            "latency_samples", self.config.max_latency_samples,
            self.config.latency_bytes,
        )
        self.current_time = 0.0
        self.event_seq = 0
        self.revision_seq = 0
        self.handoffs: list[dict[str, Any]] = []
        self.counters: dict[str, int] = defaultdict(int)
        self.blocked_hazards: list[dict[str, Any]] = []

    @classmethod
    def from_bootstrap(cls, bootstrap: Mapping[str, Any]) -> "SafeDhcpAuthority":
        config_data = bootstrap.get("config") or {}
        config = ValidatorConfig(**config_data) if config_data else ValidatorConfig()
        engine = cls(config)
        engine.apply_bootstrap(bootstrap)
        return engine

    def apply_bootstrap(self, bootstrap: Mapping[str, Any]) -> None:
        for item in bootstrap.get("relay_bindings", []):
            self.add_relay_binding(RelayBinding(**item))
        for item in bootstrap.get("pools", []):
            self.add_pool(AddressPool(**item))
        for item in bootstrap.get("servers", []):
            self.add_server(ServerState(**item))
        for item in bootstrap.get("authorities", []):
            self.add_authority(AuthorityState(**item))
        for item in bootstrap.get("reservations", []):
            reservation = Reservation(**item)
            self.add_reservation(reservation)
        for item in bootstrap.get("leases", []):
            lease = Lease(**item)
            self.add_lease(lease)
        for item in bootstrap.get("sync_states", []):
            state = SyncState(**item)
            self.sync_states.put(f"{state.server_id}|{state.link_id}", state)
        self.record_audit("bootstrap_loaded", counts=self.counts())

    def add_relay_binding(self, binding: RelayBinding) -> None:
        self.relay_bindings.put(binding.relay_id, binding)

    def add_pool(self, pool: AddressPool) -> None:
        self.pools.put(pool.pool_id, pool)

    def add_server(self, server: ServerState) -> None:
        self.servers.put(server.server_id, server)

    def add_authority(self, authority: AuthorityState) -> None:
        self.authorities.put(authority.link_id, authority)

    def add_reservation(self, reservation: Reservation) -> None:
        self.reservations.put(reservation.reservation_id, reservation)
        if reservation.active:
            self.address_claims.put(
                address_key(reservation.link_id, reservation.address),
                AddressClaim(
                    key=address_key(reservation.link_id, reservation.address),
                    link_id=reservation.link_id,
                    address=reservation.address,
                    state=CLAIM_RESERVED,
                    owner_kind="RESERVATION",
                    owner_id=reservation.reservation_id,
                    identity_key=client_identity_key(
                        reservation.link_id, reservation.mac, reservation.client_id
                    ),
                    generation=1,
                    updated_at=reservation.created_at,
                    expires_at=None,
                ),
            )

    def add_lease(self, lease: Lease) -> None:
        self.leases.put(lease.lease_id, lease)
        if lease.state == LEASE_ACTIVE:
            self.address_claims.put(
                address_key(lease.link_id, lease.address),
                AddressClaim(
                    key=address_key(lease.link_id, lease.address),
                    link_id=lease.link_id,
                    address=lease.address,
                    state=CLAIM_LEASED,
                    owner_kind="LEASE",
                    owner_id=lease.lease_id,
                    identity_key=client_identity_key(
                        lease.link_id, lease.mac, lease.client_id
                    ),
                    generation=lease.generation,
                    updated_at=lease.committed_at or lease.created_at,
                    expires_at=lease.expires_at,
                ),
            )

    def counts(self) -> dict[str, int]:
        return {
            "relay_bindings": len(self.relay_bindings),
            "pools": len(self.pools),
            "servers": len(self.servers),
            "authorities": len(self.authorities),
            "reservations": len(self.reservations),
            "leases": len(self.leases),
            "offers": len(self.offers),
            "probe_records": len(self.probes),
            "sync_states": len(self.sync_states),
            "address_claims": len(self.address_claims),
            "audit_events": len(self.audit_events),
        }

    def memory_report(self) -> list[dict[str, Any]]:
        return [
            self.relay_bindings.usage(),
            self.pools.usage(),
            self.servers.usage(),
            self.authorities.usage(),
            self.reservations.usage(),
            self.leases.usage(),
            self.offers.usage(),
            self.probes.usage(),
            self.sync_states.usage(),
            self.address_claims.usage(),
            self.nak_cooldowns.usage(),
            self.audit_events.usage(),
            self.latency_samples.usage(),
        ]

    def record_audit(self, event_type: str, **details: Any) -> None:
        self.audit_events.append(
            {"at": self.current_time, "seq": self.event_seq, "type": event_type, **details}
        )

    def record_blocked_hazard(self, code: str, event_id: str, **details: Any) -> None:
        record = {
            "at": self.current_time,
            "event_id": event_id,
            "code": code,
            **details,
        }
        self.blocked_hazards.append(record)
        self.counters[f"blocked_{code}"] += 1
        self.record_audit("hazard_blocked", hazard=code, event_id=event_id, **details)

    def handle(self, event: Mapping[str, Any]) -> Outcome:
        self.event_seq += 1
        event_id = str(event.get("event_id") or f"evt-{self.event_seq}")
        at = float(event.get("at", self.current_time))
        self.current_time = max(self.current_time, at)
        event_type = str(event.get("type", "message"))
        try:
            if event_type == "authority_prepare":
                outcome = self._handle_authority_prepare(event_id, at, event)
            elif event_type == "authority_commit":
                outcome = self._handle_authority_commit(event_id, at, event)
            elif event_type == "sync_progress":
                outcome = self._handle_sync_progress(event_id, at, event)
            elif event_type == "sync_batch":
                outcome = self._handle_sync_batch(event_id, at, event)
            elif event_type == "reconcile":
                outcome = self._handle_reconcile(event_id, at, event)
            elif event_type == "expire_leases":
                outcome = self._handle_expire(event_id, at, event)
            elif event_type in ("probe", "probe_result"):
                outcome = self._handle_probe(event_id, at, event)
            elif event_type == "message":
                outcome = self._handle_message(event_id, at, event)
            else:
                outcome = self._outcome(
                    event_id, at, False, "UNKNOWN_EVENT_TYPE",
                    message=f"unknown event type: {event_type}",
                )
        except ConfigurationError as exc:
            outcome = self._outcome(
                event_id, at, False, "CONFIGURATION_ERROR", message=str(exc)
            )
        self.counters[f"outcome_{outcome.code}"] += 1
        return outcome

    @staticmethod
    def _outcome(
        event_id: str,
        at: float,
        accepted: bool,
        code: str,
        message: str = "",
        **fields: Any,
    ) -> Outcome:
        allowed = {
            "response_type", "response_ip", "server_id", "link_id", "lease_id",
            "offer_id", "generation", "revision", "details",
        }
        kwargs = {key: value for key, value in fields.items() if key in allowed}
        return Outcome(
            event_id=event_id,
            at=at,
            accepted=accepted,
            code=code,
            message=message,
            **kwargs,
        )

    def _resolve_link(
        self, event: Mapping[str, Any], event_id: str, at: float
    ) -> tuple[RelayBinding | None, Outcome | None]:
        relay_id = str(event.get("relay_id") or "")
        if relay_id:
            binding = self.relay_bindings.get(relay_id)
            if binding is None:
                return None, self._outcome(
                    event_id, at, False, "UNKNOWN_RELAY_ID",
                    message=f"trusted relay binding not found: {relay_id}",
                    details={"relay_id": relay_id},
                )
            actual_giaddr = str(event.get("giaddr") or "")
            actual_circuit = str(event.get("circuit_id") or "")
            if actual_giaddr and actual_giaddr != binding.giaddr:
                return None, self._outcome(
                    event_id, at, False, "RELAY_GIADDR_MISMATCH",
                    link_id=binding.link_id,
                    message="message giaddr does not match trusted relay binding",
                    details={"expected": binding.giaddr, "actual": actual_giaddr},
                )
            if actual_circuit and actual_circuit != binding.circuit_id:
                return None, self._outcome(
                    event_id, at, False, "RELAY_CIRCUIT_MISMATCH",
                    link_id=binding.link_id,
                    message="Option 82 circuit-id does not match trusted relay binding",
                    details={"expected": binding.circuit_id, "actual": actual_circuit},
                )
            return binding, None

        giaddr = str(event.get("giaddr") or "")
        circuit_id = str(event.get("circuit_id") or "")
        relay_address = str(event.get("relay_address") or "")
        remote_id = str(event.get("remote_id") or "")
        candidates = [
            binding
            for binding in self.relay_bindings.values()
            if (not giaddr or binding.giaddr == giaddr)
            and (not circuit_id or binding.circuit_id == circuit_id)
            and (not relay_address or binding.relay_address == relay_address)
            and (not remote_id or binding.remote_id == remote_id)
        ]
        if len(candidates) == 1:
            return candidates[0], None
        if not candidates:
            return None, self._outcome(
                event_id, at, False, "UNKNOWN_RELAY_CONTEXT",
                message="no relay binding matches GIADDR/Option 82 context",
                details={"giaddr": giaddr, "circuit_id": circuit_id},
            )
        return None, self._outcome(
            event_id, at, False, "AMBIGUOUS_REUSED_RELAY_LABELS",
            message="reused GIADDR/circuit-id requires trusted relay identity",
            details={
                "giaddr": giaddr,
                "circuit_id": circuit_id,
                "candidate_links": [item.link_id for item in candidates],
            },
        )

    def _authority_gate(
        self, event: Mapping[str, Any], binding: RelayBinding, event_id: str, at: float
    ) -> Outcome | None:
        authority = self.authorities.get(binding.link_id)
        if authority is None:
            return self._outcome(
                event_id, at, False, "AUTHORITY_NOT_CONFIGURED",
                link_id=binding.link_id,
                message="no authority is configured for access link",
            )
        server_id = str(event.get("server_id") or "")
        if server_id == authority.server_id:
            return None
        if authority.pending_server_id and server_id == authority.pending_server_id:
            self.record_blocked_hazard(
                "AUTHORITY_SYNC_PENDING", event_id,
                link_id=binding.link_id, server_id=server_id,
            )
            return self._outcome(
                event_id, at, False, "AUTHORITY_SYNC_PENDING",
                link_id=binding.link_id, server_id=server_id,
                message="new authority has not passed replication barrier",
            )
        code = (
            "STALE_AUTHORITY_FENCED"
            if self.servers.get(server_id) and self.servers[server_id].status == SERVER_FENCED
            else "NOT_AUTHORITY"
        )
        self.record_blocked_hazard(
            code, event_id, link_id=binding.link_id, server_id=server_id,
            current_authority=authority.server_id, epoch=authority.epoch,
        )
        return self._outcome(
            event_id, at, False, code,
            link_id=binding.link_id, server_id=server_id,
            message="server has lost authority for this access link",
            details={"current_authority": authority.server_id, "epoch": authority.epoch},
        )

    def _handle_authority_prepare(
        self, event_id: str, at: float, event: Mapping[str, Any]
    ) -> Outcome:
        link_id = str(event["link_id"])
        authority = self.authorities.get(link_id)
        if authority is None:
            raise ConfigurationError(f"unknown link authority: {link_id}")
        old_server_id = str(event["old_server_id"])
        new_server_id = str(event["new_server_id"])
        if authority.server_id != old_server_id:
            return self._outcome(
                event_id, at, False, "AUTHORITY_PREPARE_STALE",
                link_id=link_id, server_id=old_server_id,
                message="prepare does not match current authority",
                details={"current": authority.server_id},
            )
        if self.servers.get(new_server_id) is None:
            raise ConfigurationError(f"unknown new server: {new_server_id}")
        authority.status = AUTH_SYNCING
        authority.pending_server_id = new_server_id
        authority.pending_epoch = int(event.get("epoch", authority.epoch + 1))
        authority.required_cursor = int(event.get("required_cursor", 0))
        authority.prepared_at = at
        new_server = self.servers[new_server_id]
        new_server.status = SERVER_RECOVERING
        self.record_audit(
            "authority_prepared", link_id=link_id, old=old_server_id,
            new=new_server_id, epoch=authority.pending_epoch,
            required_cursor=authority.required_cursor,
        )
        return self._outcome(
            event_id, at, True, "AUTHORITY_PREPARED", link_id=link_id,
            server_id=old_server_id, generation=authority.epoch,
            message="switchover prepared; old authority remains active until barrier",
        )

    def _handle_sync_progress(
        self, event_id: str, at: float, event: Mapping[str, Any]
    ) -> Outcome:
        server_id = str(event["server_id"])
        link_id = str(event["link_id"])
        cursor = int(event.get("cursor", 0))
        state = SyncState(
            server_id=server_id,
            link_id=link_id,
            cursor=cursor,
            lag_revisions=int(event.get("lag_revisions", 0)),
            status=str(event.get("status") or SYNC_CURRENT),
            last_sync_at=at,
        )
        authority = self.authorities.get(link_id)
        if authority and authority.pending_server_id == server_id:
            if cursor < authority.required_cursor and state.status == SYNC_CURRENT:
                state.status = "LAGGING"
            if cursor >= authority.required_cursor:
                state.status = SYNC_CURRENT
        self.sync_states.put(f"{server_id}|{link_id}", state)
        self.record_audit(
            "sync_progress", server=server_id, link=link_id,
            cursor=cursor, status=state.status,
        )
        return self._outcome(
            event_id, at, True, "SYNC_STATE_UPDATED", link_id=link_id,
            server_id=server_id, details={"cursor": cursor, "status": state.status},
        )

    def _handle_sync_batch(
        self, event_id: str, at: float, event: Mapping[str, Any]
    ) -> Outcome:
        server_id = str(event["server_id"])
        link_id = str(event.get("link_id") or "")
        records = event.get("records", [])
        cursor = int(event.get("cursor", len(records)))
        if link_id:
            state = self.sync_states.get(f"{server_id}|{link_id}")
            if state is None:
                state = SyncState(server_id=server_id, link_id=link_id, last_sync_at=at)
            state.cursor = max(state.cursor, cursor)
            state.last_sync_at = at
            state.status = SYNC_CURRENT
            self.sync_states.put(f"{server_id}|{link_id}", state)
        self.record_audit(
            "sync_batch_observed", server=server_id, link=link_id,
            records=len(records), cursor=cursor,
        )
        return self._outcome(
            event_id, at, True, "SYNC_BATCH_OBSERVED", link_id=link_id or None,
            server_id=server_id,
            message="replica batch updates sync cursor; canonical lease rules still fence writes",
            details={"record_count": len(records), "cursor": cursor},
        )

    def _handle_authority_commit(
        self, event_id: str, at: float, event: Mapping[str, Any]
    ) -> Outcome:
        link_id = str(event["link_id"])
        authority = self.authorities.get(link_id)
        if authority is None or not authority.pending_server_id:
            return self._outcome(
                event_id, at, False, "AUTHORITY_COMMIT_WITHOUT_PREPARE",
                link_id=link_id, message="no prepared authority transfer",
            )
        new_server_id = authority.pending_server_id
        sync_state = self.sync_states.get(f"{new_server_id}|{link_id}")
        cursor = sync_state.cursor if sync_state else int(event.get("cursor", 0))
        if cursor < authority.required_cursor and not event.get("force", False):
            return self._outcome(
                event_id, at, False, "SYNC_BARRIER_NOT_REACHED",
                link_id=link_id, server_id=new_server_id,
                message="cannot commit authority before replication barrier",
                details={"cursor": cursor, "required": authority.required_cursor},
            )
        old_server_id = authority.server_id
        duration_ms = at - authority.prepared_at if authority.prepared_at is not None else 0.0
        authority.server_id = new_server_id
        authority.epoch = int(authority.pending_epoch or authority.epoch + 1)
        authority.status = AUTH_ACTIVE
        authority.pending_server_id = None
        authority.pending_epoch = None
        authority.committed_at = at
        authority.convergence_duration_ms = duration_ms
        old_server = self.servers.get(old_server_id)
        if old_server is not None:
            old_server.status = SERVER_FENCED
        new_server = self.servers.get(new_server_id)
        if new_server is not None:
            new_server.status = SERVER_ACTIVE
            new_server.epoch = authority.epoch
        old_sync = self.sync_states.get(f"{old_server_id}|{link_id}")
        if old_sync is not None:
            old_sync.status = SYNC_FENCED
        new_sync = self.sync_states.get(f"{new_server_id}|{link_id}")
        if new_sync is not None:
            new_sync.status = SYNC_CURRENT
        handoff = {
            "link_id": link_id,
            "old_server_id": old_server_id,
            "new_server_id": new_server_id,
            "epoch": authority.epoch,
            "prepared_at": authority.prepared_at,
            "committed_at": at,
            "duration_ms": duration_ms,
            "sync_cursor": cursor,
        }
        self.handoffs.append(handoff)
        self.record_audit("authority_committed", **handoff)
        return self._outcome(
            event_id, at, True, "AUTHORITY_COMMITTED", link_id=link_id,
            server_id=new_server_id, generation=authority.epoch,
            message="new authority is active and old server is fenced",
            details=handoff,
        )

    def _handle_reconcile(self, event_id: str, at: float, event: Mapping[str, Any]) -> Outcome:
        sweep_counts = self._sweep(at)
        violations = self.audit_invariants()
        self.record_audit("reconcile", violations=len(violations), **sweep_counts)
        return self._outcome(
            event_id, at, not violations, "RECONCILE_COMPLETE",
            link_id=event.get("link_id"),
            message="authority and address views converged" if not violations else "conflicts remain",
            details={"violations": violations, "sweep": sweep_counts},
        )

    def _handle_probe(self, event_id: str, at: float, event: Mapping[str, Any]) -> Outcome:
        binding, error = self._resolve_link(event, event_id, at)
        if error is not None:
            return error
        assert binding is not None
        mac = normalize_mac(str(event["mac"]))
        client_id = normalize_client_id(str(event.get("client_id") or f"mac:{mac}"))
        address = normalize_ip(str(event["address"]))
        result = str(event.get("result") or PROBE_NO_CONFLICT)
        probe_id = str(event.get("probe_id") or f"probe-{event_id}")
        record = ProbeRecord(
            probe_id=probe_id,
            at=at,
            link_id=binding.link_id,
            address=address,
            mac=mac,
            client_id=client_id,
            result=result,
            observed_mac=str(event.get("observed_mac") or ""),
            offer_id=event.get("offer_id"),
        )
        self.probes.put(probe_id, record)
        code = "PROBE_RECORDED"
        if result == PROBE_CONFLICT:
            code = "PROBE_CONFLICT_RECORDED"
            key = address_key(binding.link_id, address)
            claim = self.address_claims.get(key)
            if claim is None:
                self.address_claims.put(
                    key,
                    AddressClaim(
                        key=key,
                        link_id=binding.link_id,
                        address=address,
                        state=CLAIM_DECLINED,
                        owner_kind="PROBE",
                        owner_id=probe_id,
                        identity_key=client_identity_key(binding.link_id, mac, client_id),
                        generation=1,
                        updated_at=at,
                    ),
                )
            self.record_audit(
                "probe_conflict", probe_id=probe_id, link_id=binding.link_id,
                address=address, observed_mac=record.observed_mac,
            )
        return self._outcome(
            event_id, at, True, code, link_id=binding.link_id,
            response_ip=address, offer_id=event.get("offer_id"),
            details={"probe_id": probe_id, "result": result},
        )

    def _handle_expire(self, event_id: str, at: float, event: Mapping[str, Any]) -> Outcome:
        lease_id = event.get("lease_id")
        if lease_id:
            return self._expire_one(event_id, at, str(lease_id), event)
        counts = self._sweep(at)
        return self._outcome(
            event_id, at, True, "LEASE_SWEEP_COMPLETED",
            message="due leases and offers swept", details=counts,
        )

    def _expire_one(
        self, event_id: str, at: float, lease_id: str, event: Mapping[str, Any]
    ) -> Outcome:
        lease = self.leases.get(lease_id)
        if lease is None:
            return self._outcome(
                event_id, at, False, "LEASE_NOT_FOUND", lease_id=lease_id,
                message="expiry targets an unknown lease",
            )
        expected_revision = event.get("expected_revision")
        if expected_revision is not None and int(expected_revision) != lease.revision:
            self.record_blocked_hazard(
                "EXPIRY_REVISION_STALE", event_id, lease_id=lease_id,
                expected_revision=int(expected_revision), current_revision=lease.revision,
            )
            return self._outcome(
                event_id, at, False, "EXPIRY_REVISION_STALE",
                lease_id=lease_id, revision=lease.revision, link_id=lease.link_id,
                message="delayed expiry belongs to an older lease revision",
                details={"expected_revision": int(expected_revision)},
            )
        expected_generation = event.get("expected_generation")
        if expected_generation is not None and int(expected_generation) != lease.generation:
            return self._outcome(
                event_id, at, False, "EXPIRY_GENERATION_STALE",
                lease_id=lease_id, generation=lease.generation, link_id=lease.link_id,
                message="delayed expiry belongs to an older binding generation",
            )
        if lease.state in CLOSED_LEASE_STATES:
            return self._outcome(
                event_id, at, True, "EXPIRY_IDEMPOTENT_CLOSED",
                lease_id=lease_id, link_id=lease.link_id, generation=lease.generation,
                message=f"lease already {lease.state}",
            )
        if lease.expires_at > at and not event.get("force", False):
            return self._outcome(
                event_id, at, False, "LEASE_NOT_DUE", lease_id=lease_id,
                link_id=lease.link_id, revision=lease.revision,
                message="lease has not reached expiry",
                details={"expires_at": lease.expires_at},
            )
        lease.state = LEASE_EXPIRED
        lease.closed_at = at
        lease.close_reason = "expired"
        self._remove_claim_for_owner(lease.link_id, lease.address, lease.lease_id)
        self.record_audit("lease_expired", lease_id=lease_id, link_id=lease.link_id, address=lease.address)
        return self._outcome(
            event_id, at, True, "LEASE_EXPIRED", lease_id=lease_id,
            link_id=lease.link_id, response_ip=lease.address, revision=lease.revision,
        )

    def _sweep(self, at: float) -> dict[str, int]:
        expired_leases = 0
        expired_offers = 0
        for lease in list(self.leases.values()):
            if lease.state == LEASE_ACTIVE and lease.expires_at <= at:
                lease.state = LEASE_EXPIRED
                lease.closed_at = at
                lease.close_reason = "expired_by_sweep"
                self._remove_claim_for_owner(lease.link_id, lease.address, lease.lease_id)
                expired_leases += 1
        for offer in list(self.offers.values()):
            if offer.state == OFFER_OPEN and offer.expires_at <= at:
                offer.state = OFFER_EXPIRED
                self._remove_claim_for_owner(offer.link_id, offer.address, offer.offer_id)
                expired_offers += 1
        if expired_leases or expired_offers:
            self.record_audit(
                "sweep_completed", at=at, expired_leases=expired_leases,
                expired_offers=expired_offers,
            )
        return {"expired_leases": expired_leases, "expired_offers": expired_offers}

    def _handle_message(self, event_id: str, at: float, event: Mapping[str, Any]) -> Outcome:
        binding, error = self._resolve_link(event, event_id, at)
        if error is not None:
            return error
        assert binding is not None
        gate = self._authority_gate(event, binding, event_id, at)
        if gate is not None:
            return gate
        message_type = str(event.get("message_type") or "")
        if message_type == DISCOVER:
            return self._handle_discover(event_id, at, event, binding)
        if message_type == REQUEST:
            return self._handle_request(event_id, at, event, binding)
        if message_type == DECLINE:
            return self._handle_decline(event_id, at, event, binding)
        if message_type == RELEASE:
            return self._handle_release(event_id, at, event, binding)
        return self._outcome(
            event_id, at, False, "UNKNOWN_DHCP_MESSAGE", link_id=binding.link_id,
            message=f"unsupported DHCP message type: {message_type}",
        )

    @staticmethod
    def _identity(event: Mapping[str, Any]) -> tuple[str, str, str]:
        mac = normalize_mac(str(event["mac"]))
        client_id = normalize_client_id(str(event.get("client_id") or f"mac:{mac}"))
        return mac, client_id, client_identity_key("", mac, client_id).split("\0", 1)[1]

    def _pool_for(self, binding: RelayBinding) -> AddressPool | None:
        return self.pools.get(binding.pool_id)

    def _claim(self, link_id: str, address: str) -> AddressClaim | None:
        return self.address_claims.get(address_key(link_id, address))

    def _put_claim(self, claim: AddressClaim) -> None:
        self.address_claims.put(claim.key, claim)

    def _remove_claim_for_owner(self, link_id: str, address: str, owner_id: str) -> None:
        key = address_key(link_id, address)
        claim = self.address_claims.get(key)
        if claim is not None and claim.owner_id == owner_id:
            self.address_claims.pop(key)

    def _address_available(
        self, pool: AddressPool, link_id: str, address: str,
        exclude_owner_id: str | None = None,
    ) -> bool:
        try:
            normalize_ip(address)
        except ValueError:
            return False
        if not ip_in_cidr(address, pool.cidr):
            return False
        if address == pool.gateway or address in pool.static_reserved:
            return False
        claim = self._claim(link_id, address)
        if claim is not None and claim.owner_id != exclude_owner_id:
            return False
        for reservation in self.reservations.values():
            if (
                reservation.link_id == link_id and reservation.address == address
                and reservation.active
                and reservation.reservation_id != exclude_owner_id
            ):
                return False
        for lease in self.leases.values():
            if (
                lease.link_id == link_id and lease.address == address
                and lease.state == LEASE_ACTIVE and lease.lease_id != exclude_owner_id
            ):
                return False
        return True

    def _find_active_lease_at(
        self, link_id: str, address: str
    ) -> Lease | None:
        matches = [
            lease for lease in self.leases.values()
            if lease.link_id == link_id and lease.address == address
            and lease.state == LEASE_ACTIVE
        ]
        return matches[0] if matches else None

    def _find_identity_lease(
        self, link_id: str, mac: str, client_id: str
    ) -> Lease | None:
        identity = client_identity_key(link_id, mac, client_id)
        matches = [
            lease for lease in self.leases.values()
            if lease.link_id == link_id and lease.state == LEASE_ACTIVE
            and client_identity_key(link_id, lease.mac, lease.client_id) == identity
        ]
        return matches[0] if matches else None

    def _migrate_mac_identity(
        self, link_id: str, mac: str, client_id: str, at: float, event_id: str
    ) -> Lease | None:
        same_mac = [
            lease for lease in self.leases.values()
            if lease.link_id == link_id and lease.mac == mac
            and lease.state == LEASE_ACTIVE
        ]
        if not same_mac:
            return None
        current = same_mac[0]
        old_client_id = current.client_id
        for stale in same_mac[1:]:
            stale.state = LEASE_SUPERSEDED
            stale.closed_at = at
            stale.close_reason = "duplicate_mac_identity_generation"
            self._remove_claim_for_owner(link_id, stale.address, stale.lease_id)
        if old_client_id != client_id:
            current.client_id = client_id
            current.generation += 1
            current.revision += 1
            current.last_renewed_at = at
            claim = self._claim(link_id, current.address)
            if claim is not None and claim.owner_id == current.lease_id:
                claim.identity_key = client_identity_key(link_id, mac, client_id)
                claim.generation = current.generation
                claim.updated_at = at
            self.record_blocked_hazard(
                "MAC_CLIENT_ID_IDENTITY_GENERATION_FENCED", event_id,
                link_id=link_id, mac=mac, address=current.address,
                old_client_id=old_client_id, new_client_id=client_id,
                generation=current.generation, lease_id=current.lease_id,
            )
        return current

    def _allocate_address(
        self, pool: AddressPool, binding: RelayBinding, event: Mapping[str, Any],
        mac: str, client_id: str, identity_lease: Lease | None,
    ) -> str | None:
        if identity_lease is not None:
            if self._address_available(
                pool, binding.link_id, identity_lease.address,
                exclude_owner_id=identity_lease.lease_id,
            ):
                return identity_lease.address
        requested = event.get("requested_ip") or event.get("ciaddr")
        if requested:
            requested_ip = normalize_ip(str(requested))
            if self._address_available(pool, binding.link_id, requested_ip):
                return requested_ip
        for candidate in iter_ip_range(pool.start_ip, pool.end_ip):
            if self._address_available(pool, binding.link_id, candidate):
                return candidate
        return None

    def _create_offer(
        self, event_id: str, at: float, event: Mapping[str, Any],
        binding: RelayBinding, pool: AddressPool, address: str,
        mac: str, client_id: str, lease: Lease | None,
    ) -> Offer:
        offer_id = str(event.get("offer_id") or f"offer-{event_id}")
        existing = self.offers.get(offer_id)
        if existing is not None:
            return existing
        lease_id = str(event.get("lease_id") or (lease.lease_id if lease else f"lease-{offer_id}"))
        generation = int(event.get("generation") or (lease.generation if lease else 1))
        ttl = float(event.get("offer_ttl_seconds") or self.config.offer_ttl_seconds)
        authority = self.authorities[binding.link_id]
        offer = Offer(
            offer_id=offer_id,
            event_id=event_id,
            link_id=binding.link_id,
            pool_id=pool.pool_id,
            tenant_id=binding.tenant_id,
            relay_id=binding.relay_id,
            mac=mac,
            client_id=client_id,
            address=address,
            xid=int(event.get("xid") or 0),
            server_id=str(event.get("server_id") or authority.server_id),
            authority_epoch=authority.epoch,
            generation=generation,
            lease_id=lease_id,
            state=OFFER_OPEN,
            created_at=at,
            expires_at=at + ttl,
            ttl_seconds=ttl,
        )
        self.offers.put(offer_id, offer)
        self._put_claim(AddressClaim(
            key=address_key(binding.link_id, address),
            link_id=binding.link_id,
            address=address,
            state=CLAIM_OFFERED,
            owner_kind="OFFER",
            owner_id=offer_id,
            identity_key=client_identity_key(binding.link_id, mac, client_id),
            generation=generation,
            updated_at=at,
            expires_at=offer.expires_at,
        ))
        self.record_audit(
            "offer_created", offer_id=offer_id, link_id=binding.link_id,
            address=address, mac=mac, client_id=client_id, xid=offer.xid,
        )
        return offer

    def _handle_discover(
        self, event_id: str, at: float, event: Mapping[str, Any], binding: RelayBinding
    ) -> Outcome:
        pool = self._pool_for(binding)
        if pool is None:
            return self._outcome(
                event_id, at, False, "POOL_NOT_CONFIGURED", link_id=binding.link_id,
                message="relay binding has no address pool",
            )
        mac, client_id, _ = self._identity(event)
        xid = int(event.get("xid") or 0)
        if xid:
            for offer in self.offers.values():
                if (
                    offer.link_id == binding.link_id and offer.xid == xid
                    and offer.mac == mac and offer.client_id == client_id
                    and offer.state == OFFER_OPEN
                ):
                    return self._outcome(
                        event_id, at, True, "OFFER_RETRANSMITTED",
                        response_type=OFFER, response_ip=offer.address,
                        link_id=binding.link_id, offer_id=offer.offer_id,
                        lease_id=offer.lease_id, generation=offer.generation,
                        message="retransmitted DISCOVER reuses open offer",
                    )
        migrated = self._migrate_mac_identity(
            binding.link_id, mac, client_id, at, event_id
        )
        identity_lease = migrated or self._find_identity_lease(
            binding.link_id, mac, client_id
        )
        address = self._allocate_address(
            pool, binding, event, mac, client_id, identity_lease
        )
        if address is None:
            self.counters["pool_exhausted"] += 1
            return self._outcome(
                event_id, at, False, "POOL_EXHAUSTED", link_id=binding.link_id,
                message="no address satisfies identity, claim and pool constraints",
            )
        offer = self._create_offer(
            event_id, at, event, binding, pool, address, mac, client_id, identity_lease
        )
        return self._outcome(
            event_id, at, True, "OFFER_CREATED", response_type=OFFER,
            response_ip=address, server_id=event.get("server_id"),
            link_id=binding.link_id, offer_id=offer.offer_id,
            lease_id=offer.lease_id, generation=offer.generation,
            message="authoritative offer created with provisional address claim",
        )

    def _renew_lease(
        self, lease: Lease, at: float, client_state: str
    ) -> Outcome:
        self.revision_seq += 1
        lease.revision += 1
        lease.state = LEASE_ACTIVE
        lease.expires_at = at + lease.ttl_seconds
        lease.last_renewed_at = at
        lease.renewal_count += 1
        claim = self._claim(lease.link_id, lease.address)
        if claim is not None and claim.owner_id == lease.lease_id:
            claim.state = CLAIM_LEASED
            claim.expires_at = lease.expires_at
            claim.updated_at = at
        code = {
            "INIT-REBOOT": "ACK_INIT_REBOOT_BINDING",
            "RENEW": "ACK_RENEWED",
            "REBIND": "ACK_REBOUND",
        }.get(client_state, "ACK_REQUEST")
        self.record_audit(
            "lease_renewed", lease_id=lease.lease_id, link_id=lease.link_id,
            address=lease.address, client_state=client_state or "REQUEST",
            revision=lease.revision, renewal_count=lease.renewal_count,
        )
        return self._outcome(
            "", at, True, code, response_type=ACK, response_ip=lease.address,
            link_id=lease.link_id, lease_id=lease.lease_id,
            generation=lease.generation, revision=lease.revision,
            message="original binding renewed by current authority",
        )

    def _nak(
        self, event_id: str, at: float, event: Mapping[str, Any],
        binding: RelayBinding, code: str, message: str, **details: Any
    ) -> Outcome:
        mac = str(event.get("mac") or "")
        client_id = str(event.get("client_id") or "")
        target = str(
            event.get("requested_ip") or event.get("ciaddr") or event.get("assigned_ip") or ""
        )
        key = f"{binding.link_id}|{mac}|{client_id}|{target}"
        previous = self.nak_cooldowns.get(key)
        coalesced = False
        if previous is not None and at - float(previous.get("at", 0.0)) <= self.config.nak_cooldown_seconds:
            coalesced = True
        self.nak_cooldowns.put(key, {"at": at, "code": code, "count": int(previous.get("count", 0)) + 1 if previous else 1})
        self.counters["authoritative_nak"] += 1
        self.record_audit("nak_issued", code=code, link_id=binding.link_id, target=target, coalesced=coalesced)
        return self._outcome(
            event_id, at, True, code, response_type=NAK,
            response_ip=target or None, link_id=binding.link_id,
            message=message, details={"coalesced_retransmission": coalesced, **details},
        )

    def _commit_offer(
        self, event_id: str, at: float, event: Mapping[str, Any],
        binding: RelayBinding, offer: Offer
    ) -> Outcome:
        mac, client_id, _ = self._identity(event)
        if mac != offer.mac or client_id != offer.client_id:
            return self._nak(
                event_id, at, event, binding, "OFFER_IDENTITY_MISMATCH",
                "REQUEST identity does not match offered client identity",
                offer_id=offer.offer_id,
            )
        requested = event.get("requested_ip") or event.get("ciaddr")
        if requested and normalize_ip(str(requested)) != offer.address:
            return self._nak(
                event_id, at, event, binding, "OFFER_ADDRESS_MISMATCH",
                "REQUESTed address differs from authoritative offer",
                offer_id=offer.offer_id, offered=offer.address, requested=requested,
            )
        existing = self.leases.get(offer.lease_id or "") if offer.lease_id else None
        if existing is not None:
            if existing.state != LEASE_ACTIVE:
                return self._nak(
                    event_id, at, event, binding, "OFFER_LEASE_NOT_ACTIVE",
                    "offered binding is no longer active", lease_id=existing.lease_id,
                )
            existing.expires_at = at + existing.ttl_seconds
            existing.last_renewed_at = at
            existing.renewal_count += 1
            existing.revision += 1
            offer.state = OFFER_ACCEPTED
            self._put_claim(AddressClaim(
                key=address_key(binding.link_id, existing.address),
                link_id=binding.link_id, address=existing.address,
                state=CLAIM_LEASED, owner_kind="LEASE", owner_id=existing.lease_id,
                identity_key=client_identity_key(binding.link_id, existing.mac, existing.client_id),
                generation=existing.generation, updated_at=at,
                expires_at=existing.expires_at,
            ))
            self.record_audit("offer_accepted_existing_lease", offer_id=offer.offer_id, lease_id=existing.lease_id)
            return self._outcome(
                event_id, at, True, "ACK_EXISTING_BINDING", response_type=ACK,
                response_ip=existing.address, link_id=binding.link_id,
                lease_id=existing.lease_id, generation=existing.generation,
                revision=existing.revision,
                message="REQUEST accepts the original binding",
            )
        authority = self.authorities[binding.link_id]
        self.revision_seq += 1
        lease = Lease(
            lease_id=offer.lease_id or f"lease-{offer.offer_id}",
            link_id=binding.link_id,
            pool_id=offer.pool_id,
            tenant_id=offer.tenant_id,
            mac=offer.mac,
            client_id=offer.client_id,
            address=offer.address,
            state=LEASE_ACTIVE,
            generation=offer.generation,
            revision=self.revision_seq,
            authority_epoch=authority.epoch,
            owner_server_id=str(event.get("server_id") or offer.server_id),
            xid=offer.xid,
            offer_id=offer.offer_id,
            created_at=offer.created_at,
            committed_at=at,
            expires_at=at + self.config.default_ttl_seconds,
            ttl_seconds=self.config.default_ttl_seconds,
            last_renewed_at=at,
            renewal_count=1,
        )
        self.leases.put(lease.lease_id, lease)
        offer.state = OFFER_ACCEPTED
        self._put_claim(AddressClaim(
            key=address_key(binding.link_id, lease.address),
            link_id=binding.link_id, address=lease.address,
            state=CLAIM_LEASED, owner_kind="LEASE", owner_id=lease.lease_id,
            identity_key=client_identity_key(binding.link_id, lease.mac, lease.client_id),
            generation=lease.generation, updated_at=at, expires_at=lease.expires_at,
        ))
        self.record_audit(
            "lease_committed", lease_id=lease.lease_id, offer_id=offer.offer_id,
            link_id=binding.link_id, address=lease.address, epoch=authority.epoch,
        )
        return self._outcome(
            event_id, at, True, "ACK_NEW_LEASE", response_type=ACK,
            response_ip=lease.address, server_id=event.get("server_id"),
            link_id=binding.link_id, lease_id=lease.lease_id,
            offer_id=offer.offer_id, generation=lease.generation, revision=lease.revision,
            message="new lease committed after authoritative offer",
        )

    def _handle_request(
        self, event_id: str, at: float, event: Mapping[str, Any], binding: RelayBinding
    ) -> Outcome:
        if event.get("offer_id"):
            offer = self.offers.get(str(event["offer_id"]))
            if offer is None:
                return self._nak(
                    event_id, at, event, binding, "OFFER_NOT_FOUND",
                    "REQUEST references unknown or evicted offer",
                )
            if offer.state == OFFER_ACCEPTED:
                lease = self.leases.get(offer.lease_id or "")
                if lease is not None:
                    return self._outcome(
                        event_id, at, True, "ACK_RETRANSMITTED_REQUEST",
                        response_type=ACK, response_ip=lease.address,
                        link_id=binding.link_id, lease_id=lease.lease_id,
                        generation=lease.generation, revision=lease.revision,
                        message="accepted REQUEST retransmission returns same ACK",
                    )
            if offer.state != OFFER_OPEN:
                return self._nak(
                    event_id, at, event, binding, "OFFER_NOT_COMMITTABLE",
                    f"offer is {offer.state}", offer_id=offer.offer_id,
                )
            return self._commit_offer(event_id, at, event, binding, offer)

        target = event.get("requested_ip") or event.get("ciaddr") or event.get("assigned_ip")
        if not target:
            return self._nak(
                event_id, at, event, binding, "REQUEST_WITHOUT_ADDRESS",
                "renewal/rebind/init-reboot REQUEST must carry an address",
            )
        target_ip = normalize_ip(str(target))
        mac, client_id, _ = self._identity(event)
        expected_lease_id = event.get("lease_id")
        if expected_lease_id:
            lease = self.leases.get(str(expected_lease_id))
            if lease is None:
                return self._nak(
                    event_id, at, event, binding, "LEASE_NOT_FOUND",
                    "REQUEST references an unknown lease instance",
                    lease_id=str(expected_lease_id),
                )
            if lease.link_id != binding.link_id or lease.address != target_ip:
                return self._nak(
                    event_id, at, event, binding, "LEASE_SCOPE_MISMATCH",
                    "lease instance does not belong to this link or address",
                    lease_id=lease.lease_id,
                )
            if event.get("lease_generation") is not None and int(event["lease_generation"]) != lease.generation:
                return self._nak(
                    event_id, at, event, binding, "LEASE_GENERATION_MISMATCH",
                    "client uses an old lease generation",
                    lease_id=lease.lease_id, current_generation=lease.generation,
                )
            if lease.mac != mac or lease.client_id != client_id:
                return self._nak(
                    event_id, at, event, binding, "CLIENT_IDENTITY_MISMATCH",
                    "MAC/client-id do not match the original lease",
                    lease_id=lease.lease_id,
                )
            if lease.state != LEASE_ACTIVE:
                return self._nak(
                    event_id, at, event, binding, "LEASE_NOT_ACTIVE",
                    f"lease state is {lease.state}", lease_id=lease.lease_id,
                )
            renewed = self._renew_lease(lease, at, str(event.get("client_state") or ""))
            renewed.event_id = event_id
            return renewed

        lease = self._find_active_lease_at(binding.link_id, target_ip)
        if lease is not None:
            if lease.mac != mac or lease.client_id != client_id:
                return self._nak(
                    event_id, at, event, binding, "CLIENT_IDENTITY_MISMATCH",
                    "address belongs to another client identity",
                    lease_id=lease.lease_id,
                )
            renewed = self._renew_lease(lease, at, str(event.get("client_state") or ""))
            renewed.event_id = event_id
            return renewed

        reservation = next(
            (
                item for item in self.reservations.values()
                if item.link_id == binding.link_id and item.address == target_ip
                and item.active
            ),
            None,
        )
        pool = self._pool_for(binding)
        if reservation is not None:
            return self._nak(
                event_id, at, event, binding, "ADDRESS_RESERVED_FOR_OTHER_IDENTITY",
                "requested address has an active reservation",
                reservation_id=reservation.reservation_id,
            )
        if pool is None or not ip_in_cidr(target_ip, pool.cidr):
            return self._nak(
                event_id, at, event, binding, "ADDRESS_OUTSIDE_POOL",
                "requested address is outside the authoritative pool",
            )
        return self._nak(
            event_id, at, event, binding, "NO_VALID_BINDING",
            "no original valid lease exists; explicit NAK is required",
        )

    def _apply_decline_to_lease(
        self, event_id: str, at: float, event: Mapping[str, Any],
        binding: RelayBinding, lease: Lease
    ) -> Outcome:
        mac = normalize_mac(str(event["mac"]))
        client_id = normalize_client_id(str(event.get("client_id") or f"mac:{mac}"))
        if lease.mac != mac or lease.client_id != client_id:
            self.record_blocked_hazard(
                "DECLINE_NOT_ORIGINAL_BINDING", event_id,
                link_id=binding.link_id, address=lease.address,
                lease_id=lease.lease_id,
            )
            return self._outcome(
                event_id, at, False, "DECLINE_NOT_ORIGINAL_BINDING",
                link_id=binding.link_id, lease_id=lease.lease_id,
                message="DECLINE identity does not match the targeted original lease",
            )
        if lease.state == LEASE_DECLINED:
            return self._outcome(
                event_id, at, True, "DECLINE_IDEMPOTENT", link_id=binding.link_id,
                lease_id=lease.lease_id, response_ip=lease.address,
                message="lease already declined and quarantined",
            )
        lease.state = LEASE_DECLINED
        lease.closed_at = at
        lease.close_reason = "client_declined"
        claim = self._claim(binding.link_id, lease.address)
        if claim is not None and claim.owner_id == lease.lease_id:
            claim.state = CLAIM_DECLINED
            claim.updated_at = at
        self.record_audit("lease_declined", lease_id=lease.lease_id, link_id=binding.link_id, address=lease.address)
        return self._outcome(
            event_id, at, True, "DECLINE_LEASE_QUARANTINED",
            link_id=binding.link_id, lease_id=lease.lease_id,
            response_ip=lease.address, generation=lease.generation,
            message="only the original lease was declined; address is quarantined",
        )

    def _handle_decline(
        self, event_id: str, at: float, event: Mapping[str, Any], binding: RelayBinding
    ) -> Outcome:
        target = event.get("requested_ip") or event.get("assigned_ip") or event.get("ciaddr")
        if not target:
            return self._outcome(
                event_id, at, False, "DECLINE_WITHOUT_ADDRESS",
                link_id=binding.link_id, message="DECLINE must identify an address",
            )
        target_ip = normalize_ip(str(target))
        if event.get("offer_id"):
            offer = self.offers.get(str(event["offer_id"]))
            if offer is None:
                return self._outcome(
                    event_id, at, False, "DECLINE_UNKNOWN_OFFER",
                    link_id=binding.link_id, message="decline references unknown offer",
                )
            if offer.state == OFFER_DECLINED:
                return self._outcome(
                    event_id, at, True, "DECLINE_IDEMPOTENT",
                    link_id=binding.link_id, offer_id=offer.offer_id,
                    response_ip=offer.address, message="offer already declined",
                )
            offer.state = OFFER_DECLINED
            claim = self._claim(binding.link_id, offer.address)
            if claim is not None and claim.owner_id == offer.offer_id:
                claim.state = CLAIM_DECLINED
                claim.updated_at = at
            self.record_audit("offer_declined", offer_id=offer.offer_id, address=offer.address)
            return self._outcome(
                event_id, at, True, "DECLINE_OFFER_QUARANTINED",
                link_id=binding.link_id, offer_id=offer.offer_id,
                response_ip=offer.address,
                message="uncommitted offer was declined and address quarantined",
            )
        if event.get("lease_id"):
            lease = self.leases.get(str(event["lease_id"]))
            if lease is None:
                self.record_blocked_hazard(
                    "DECLINE_UNKNOWN_LEASE", event_id, link_id=binding.link_id,
                    address=target_ip, lease_id=str(event["lease_id"]),
                )
                return self._outcome(
                    event_id, at, False, "DECLINE_UNKNOWN_LEASE",
                    link_id=binding.link_id, lease_id=str(event["lease_id"]),
                    message="wrong or replicated DECLINE cannot create/delete another lease",
                )
            if lease.link_id != binding.link_id or lease.address != target_ip:
                return self._outcome(
                    event_id, at, False, "DECLINE_SCOPE_MISMATCH",
                    link_id=binding.link_id, lease_id=lease.lease_id,
                    message="DECLINE targets a different link or address",
                )
            return self._apply_decline_to_lease(event_id, at, event, binding, lease)
        lease = self._find_active_lease_at(binding.link_id, target_ip)
        if lease is not None:
            return self._apply_decline_to_lease(event_id, at, event, binding, lease)
        claim = self._claim(binding.link_id, target_ip)
        if claim is not None and claim.owner_kind == "OFFER":
            offer = self.offers.get(claim.owner_id)
            if offer is not None and offer.state == OFFER_OPEN:
                event_copy = dict(event)
                event_copy["offer_id"] = offer.offer_id
                return self._handle_decline(event_id, at, event_copy, binding)
        self.record_blocked_hazard(
            "DECLINE_NO_ORIGINAL_BINDING", event_id, link_id=binding.link_id,
            address=target_ip,
        )
        return self._outcome(
            event_id, at, False, "DECLINE_NO_ORIGINAL_BINDING",
            link_id=binding.link_id, response_ip=target_ip,
            message="DECLINE has no matching original offer or lease; no state changed",
        )

    def _handle_release(
        self, event_id: str, at: float, event: Mapping[str, Any], binding: RelayBinding
    ) -> Outcome:
        target = event.get("ciaddr") or event.get("requested_ip") or event.get("assigned_ip")
        if not target:
            return self._outcome(
                event_id, at, False, "RELEASE_WITHOUT_ADDRESS",
                link_id=binding.link_id, message="RELEASE must identify an address",
            )
        target_ip = normalize_ip(str(target))
        lease_id = event.get("lease_id")
        if lease_id and lease_id in self.reservations:
            reservation = self.reservations[str(lease_id)]
            if reservation.link_id != binding.link_id or reservation.address != target_ip:
                return self._outcome(
                    event_id, at, False, "RELEASE_SCOPE_MISMATCH",
                    link_id=binding.link_id, lease_id=reservation.reservation_id,
                )
            mac = normalize_mac(str(event["mac"]))
            client_id = normalize_client_id(str(event.get("client_id") or f"mac:{mac}"))
            if reservation.mac != mac or reservation.client_id != client_id:
                return self._outcome(
                    event_id, at, False, "RELEASE_NOT_ORIGINAL_BINDING",
                    link_id=binding.link_id, lease_id=reservation.reservation_id,
                )
            if not reservation.active:
                return self._outcome(
                    event_id, at, True, "RELEASE_IDEMPOTENT",
                    link_id=binding.link_id, lease_id=reservation.reservation_id,
                    response_ip=target_ip,
                )
            reservation.active = False
            self._remove_claim_for_owner(
                binding.link_id, target_ip, reservation.reservation_id
            )
            self.record_audit("reservation_released", reservation_id=reservation.reservation_id)
            return self._outcome(
                event_id, at, True, "RELEASE_RESERVATION_APPLIED",
                link_id=binding.link_id, lease_id=reservation.reservation_id,
                response_ip=target_ip,
                message="only the original reservation was released",
            )
        if lease_id:
            lease = self.leases.get(str(lease_id))
            if lease is None:
                self.record_blocked_hazard(
                    "RELEASE_UNKNOWN_LEASE", event_id, link_id=binding.link_id,
                    address=target_ip, lease_id=str(lease_id),
                )
                return self._outcome(
                    event_id, at, False, "RELEASE_UNKNOWN_LEASE",
                    link_id=binding.link_id, lease_id=str(lease_id),
                    message="RELEASE cannot delete a lease from the wrong server view",
                )
            if lease.link_id != binding.link_id or lease.address != target_ip:
                return self._outcome(
                    event_id, at, False, "RELEASE_SCOPE_MISMATCH",
                    link_id=binding.link_id, lease_id=lease.lease_id,
                )
            if event.get("lease_generation") is not None and int(event["lease_generation"]) != lease.generation:
                return self._outcome(
                    event_id, at, False, "RELEASE_GENERATION_STALE",
                    link_id=binding.link_id, lease_id=lease.lease_id,
                    generation=lease.generation,
                    message="RELEASE references an old generation",
                )
            mac = normalize_mac(str(event["mac"]))
            client_id = normalize_client_id(str(event.get("client_id") or f"mac:{mac}"))
            if lease.mac != mac or lease.client_id != client_id:
                return self._outcome(
                    event_id, at, False, "RELEASE_NOT_ORIGINAL_BINDING",
                    link_id=binding.link_id, lease_id=lease.lease_id,
                    message="RELEASE identity does not match the original lease",
                )
            if lease.state == LEASE_RELEASED:
                return self._outcome(
                    event_id, at, True, "RELEASE_IDEMPOTENT",
                    link_id=binding.link_id, lease_id=lease.lease_id,
                    response_ip=target_ip,
                )
            lease.state = LEASE_RELEASED
            lease.closed_at = at
            lease.close_reason = "client_release"
            self._remove_claim_for_owner(binding.link_id, target_ip, lease.lease_id)
            self.record_audit("lease_released", lease_id=lease.lease_id, link_id=binding.link_id, address=target_ip)
            return self._outcome(
                event_id, at, True, "RELEASE_APPLIED", link_id=binding.link_id,
                lease_id=lease.lease_id, response_ip=target_ip, generation=lease.generation,
                message="exact original lease released",
            )
        lease = self._find_active_lease_at(binding.link_id, target_ip)
        if lease is None:
            return self._outcome(
                event_id, at, False, "RELEASE_NO_MATCHING_LEASE",
                link_id=binding.link_id, response_ip=target_ip,
            )
        event_copy = dict(event)
        event_copy["lease_id"] = lease.lease_id
        return self._handle_release(event_id, at, event_copy, binding)

    def audit_invariants(self) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []
        active_by_address: dict[tuple[str, str], list[Lease]] = defaultdict(list)
        active_by_mac_link: dict[str, list[Lease]] = defaultdict(list)
        active_by_identity: dict[str, list[Lease]] = defaultdict(list)
        for lease in self.leases.values():
            if lease.state != LEASE_ACTIVE:
                continue
            active_by_address[(lease.link_id, lease.address)].append(lease)
            active_by_mac_link[link_mac_key(lease.link_id, lease.mac)].append(lease)
            active_by_identity[
                client_identity_key(lease.link_id, lease.mac, lease.client_id)
            ].append(lease)
        for (link_id, address), leases in active_by_address.items():
            if len(leases) > 1:
                violations.append({
                    "code": "DUPLICATE_ACTIVE_LEASE_ADDRESS",
                    "link_id": link_id, "address": address,
                    "lease_ids": [item.lease_id for item in leases],
                })
        for key, leases in active_by_mac_link.items():
            if len(leases) > 1:
                violations.append({
                    "code": "DUPLICATE_ACTIVE_MAC_ON_LINK",
                    "identity_key": key, "lease_ids": [item.lease_id for item in leases],
                })
        for key, leases in active_by_identity.items():
            if len(leases) > 1:
                violations.append({
                    "code": "DUPLICATE_ACTIVE_CLIENT_IDENTITY",
                    "identity_key": key, "lease_ids": [item.lease_id for item in leases],
                })
        for claim in self.address_claims.values():
            if claim.state == CLAIM_LEASED:
                lease = self.leases.get(claim.owner_id)
                if lease is None or lease.state != LEASE_ACTIVE:
                    violations.append({"code": "CLAIM_LEASE_MISSING", "claim": dataclasses.asdict(claim)})
                elif lease.link_id != claim.link_id or lease.address != claim.address:
                    violations.append({"code": "CLAIM_LEASE_SCOPE_MISMATCH", "claim": dataclasses.asdict(claim)})
            elif claim.state == CLAIM_OFFERED:
                offer = self.offers.get(claim.owner_id)
                if offer is None or offer.state != OFFER_OPEN:
                    violations.append({"code": "CLAIM_OFFER_MISSING", "claim": dataclasses.asdict(claim)})
            elif claim.state == CLAIM_RESERVED:
                reservation = self.reservations.get(claim.owner_id)
                if reservation is None or not reservation.active:
                    violations.append({"code": "CLAIM_RESERVATION_MISSING", "claim": dataclasses.asdict(claim)})
        for lease in self.leases.values():
            if lease.state == LEASE_ACTIVE:
                claim = self._claim(lease.link_id, lease.address)
                if claim is None or claim.owner_id != lease.lease_id or claim.state != CLAIM_LEASED:
                    violations.append({
                        "code": "ACTIVE_LEASE_WITHOUT_ADDRESS_CLAIM",
                        "lease_id": lease.lease_id, "link_id": lease.link_id,
                        "address": lease.address,
                    })
        label_groups: dict[tuple[str, str], list[RelayBinding]] = defaultdict(list)
        for binding in self.relay_bindings.values():
            label_groups[(binding.giaddr, binding.circuit_id)].append(binding)
        for labels, bindings in label_groups.items():
            if len(bindings) > 1 and len({item.relay_id for item in bindings}) != len(bindings):
                violations.append({"code": "REUSED_RELAY_LABEL_WITHOUT_IDENTITY", "labels": labels})
        for usage in self.memory_report():
            if not usage["within_caps"]:
                violations.append({"code": "MEMORY_CAP_VIOLATION", "usage": usage})
        return violations

    def export_state(self) -> dict[str, Any]:
        return {
            "schema": "dhcpv4-lease-rebind-state/1",
            "current_time": self.current_time,
            "counts": self.counts(),
            "memory": self.memory_report(),
            "handoffs": self.handoffs,
            "counters": dict(self.counters),
            "blocked_hazards": self.blocked_hazards,
            "authorities": [dataclasses.asdict(item) for item in self.authorities.values()],
            "sync_states": [dataclasses.asdict(item) for item in self.sync_states.values()],
            "relay_bindings": [dataclasses.asdict(item) for item in self.relay_bindings.values()],
            "pools": [dataclasses.asdict(item) for item in self.pools.values()],
            "reservations": [dataclasses.asdict(item) for item in self.reservations.values()],
            "leases": [dataclasses.asdict(item) for item in self.leases.values()],
            "offers": [dataclasses.asdict(item) for item in self.offers.values()],
            "probe_records": [dataclasses.asdict(item) for item in self.probes.values()],
            "audit_tail": self.audit_events.snapshot()[-50:],
        }
