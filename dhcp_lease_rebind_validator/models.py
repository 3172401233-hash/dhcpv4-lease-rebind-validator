from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SCHEMA = "dhcpv4-lease-rebind-validator/1"

DISCOVER = "DISCOVER"
REQUEST = "REQUEST"
DECLINE = "DECLINE"
RELEASE = "RELEASE"
OFFER = "OFFER"
ACK = "ACK"
NAK = "NAK"

INIT = "INIT"
INIT_REBOOT = "INIT-REBOOT"
RENEW = "RENEW"
REBIND = "REBIND"

SERVER_STANDBY = "STANDBY"
SERVER_ACTIVE = "ACTIVE"
SERVER_RECOVERING = "RECOVERING"
SERVER_FENCED = "FENCED"

AUTH_ACTIVE = "ACTIVE"
AUTH_SYNCING = "SYNCING"
AUTH_FENCED = "FENCED"

SYNC_CURRENT = "CURRENT"
SYNC_LAGGING = "LAGGING"
SYNC_FENCED = "FENCED"

LEASE_ACTIVE = "ACTIVE"
LEASE_DECLINED = "DECLINED"
LEASE_RELEASED = "RELEASED"
LEASE_EXPIRED = "EXPIRED"
LEASE_SUPERSEDED = "SUPERSEDED"

OFFER_OPEN = "OPEN"
OFFER_ACCEPTED = "ACCEPTED"
OFFER_DECLINED = "DECLINED"
OFFER_EXPIRED = "EXPIRED"
OFFER_SUPERSEDED = "SUPERSEDED"

PROBE_NO_CONFLICT = "NO_CONFLICT"
PROBE_CONFLICT = "CONFLICT"

CLAIM_RESERVED = "RESERVED"
CLAIM_OFFERED = "OFFERED"
CLAIM_LEASED = "LEASED"
CLAIM_DECLINED = "DECLINED"


@dataclass(frozen=True, slots=True)
class RelayBinding:
    relay_id: str
    tenant_id: str
    network_id: str
    link_id: str
    relay_address: str
    giaddr: str
    circuit_id: str
    remote_id: str
    segment: str
    pool_id: str


@dataclass(frozen=True, slots=True)
class AddressPool:
    pool_id: str
    tenant_id: str
    network_id: str
    link_id: str
    cidr: str
    gateway: str
    start_ip: str
    end_ip: str
    static_reserved: tuple[str, ...] = ()


@dataclass(slots=True)
class Reservation:
    reservation_id: str
    link_id: str
    pool_id: str
    tenant_id: str
    address: str
    mac: str
    client_id: str
    created_at: float = 0.0
    active: bool = True


@dataclass(slots=True)
class ServerState:
    server_id: str
    address: str
    status: str = SERVER_STANDBY
    epoch: int = 0


@dataclass(slots=True)
class AuthorityState:
    link_id: str
    server_id: str
    epoch: int
    status: str = AUTH_ACTIVE
    pending_server_id: str | None = None
    pending_epoch: int | None = None
    required_cursor: int = 0
    prepared_at: float | None = None
    committed_at: float | None = None
    convergence_duration_ms: float | None = None


@dataclass(slots=True)
class SyncState:
    server_id: str
    link_id: str
    cursor: int = 0
    lag_revisions: int = 0
    status: str = SYNC_CURRENT
    last_sync_at: float = 0.0


@dataclass(slots=True)
class Lease:
    lease_id: str
    link_id: str
    pool_id: str
    tenant_id: str
    mac: str
    client_id: str
    address: str
    state: str = LEASE_ACTIVE
    kind: str = "DYNAMIC"
    generation: int = 1
    revision: int = 1
    authority_epoch: int = 1
    owner_server_id: str = ""
    xid: int = 0
    offer_id: str | None = None
    created_at: float = 0.0
    committed_at: float | None = None
    expires_at: float = 0.0
    ttl_seconds: float = 3600.0
    last_renewed_at: float | None = None
    renewal_count: int = 0
    closed_at: float | None = None
    close_reason: str = ""


@dataclass(slots=True)
class Offer:
    offer_id: str
    event_id: str
    link_id: str
    pool_id: str
    tenant_id: str
    relay_id: str
    mac: str
    client_id: str
    address: str
    xid: int
    server_id: str
    authority_epoch: int
    generation: int = 1
    lease_id: str | None = None
    state: str = OFFER_OPEN
    created_at: float = 0.0
    expires_at: float = 0.0
    ttl_seconds: float = 120.0


@dataclass(slots=True)
class ProbeRecord:
    probe_id: str
    at: float
    link_id: str
    address: str
    mac: str
    client_id: str
    result: str
    observed_mac: str = ""
    offer_id: str | None = None


@dataclass(slots=True)
class AddressClaim:
    key: str
    link_id: str
    address: str
    state: str
    owner_kind: str
    owner_id: str
    identity_key: str
    generation: int
    updated_at: float
    expires_at: float | None = None


@dataclass(slots=True)
class Outcome:
    event_id: str
    at: float
    accepted: bool
    code: str
    response_type: str | None = None
    response_ip: str | None = None
    server_id: str | None = None
    link_id: str | None = None
    lease_id: str | None = None
    offer_id: str | None = None
    generation: int | None = None
    revision: int | None = None
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "at": self.at,
            "accepted": self.accepted,
            "code": self.code,
            "response_type": self.response_type,
            "response_ip": self.response_ip,
            "server_id": self.server_id,
            "link_id": self.link_id,
            "lease_id": self.lease_id,
            "offer_id": self.offer_id,
            "generation": self.generation,
            "revision": self.revision,
            "message": self.message,
            "details": self.details,
        }


@dataclass(slots=True)
class Check:
    check_id: str
    title: str
    passed: bool
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "passed": self.passed,
            "details": self.details,
        }
