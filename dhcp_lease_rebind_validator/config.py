from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ValidatorConfig:
    """Deterministic SLO and hard memory budgets for the validator."""

    seed: int = 81974
    renewal_campaign_count: int = 12_000
    quick_renewal_count: int = 1_200
    allocation_cycle_count: int = 256
    quick_allocation_cycles: int = 32
    background_clients_per_link: int = 48
    success_ratio_floor: float = 0.999
    handoff_budget_ms: float = 1_000.0
    default_ttl_seconds: float = 3_600.0
    offer_ttl_seconds: float = 120.0
    nak_cooldown_seconds: float = 1.0

    max_leases: int = 512
    lease_bytes: int = 1024 * 1024
    max_offers: int = 1024
    offer_bytes: int = 512 * 1024
    max_probe_records: int = 2_048
    probe_bytes: int = 256 * 1024
    max_relay_bindings: int = 128
    relay_binding_bytes: int = 128 * 1024
    max_sync_states: int = 64
    sync_state_bytes: int = 128 * 1024
    max_reservations: int = 256
    reservation_bytes: int = 128 * 1024
    max_address_claims: int = 1_024
    address_claim_bytes: int = 256 * 1024
    max_servers: int = 32
    server_bytes: int = 64 * 1024
    max_authorities: int = 32
    authority_bytes: int = 64 * 1024
    max_nak_cooldowns: int = 1_024
    nak_cooldown_bytes: int = 128 * 1024
    max_audit_events: int = 4_000
    audit_bytes: int = 768 * 1024
    max_latency_samples: int = 20_000
    latency_bytes: int = 4 * 1024 * 1024

    def validate(self) -> None:
        if self.renewal_campaign_count <= 0 or self.quick_renewal_count <= 0:
            raise ValueError("renewal counts must be positive")
        if not 0.0 <= self.success_ratio_floor <= 1.0:
            raise ValueError("success_ratio_floor must be in [0, 1]")
        if self.handoff_budget_ms <= 0:
            raise ValueError("handoff_budget_ms must be positive")
        for field_name in (
            "lease_bytes",
            "offer_bytes",
            "probe_bytes",
            "relay_binding_bytes",
            "sync_state_bytes",
            "reservation_bytes",
            "address_claim_bytes",
            "server_bytes",
            "authority_bytes",
            "nak_cooldown_bytes",
            "audit_bytes",
            "latency_bytes",
        ):
            if getattr(self, field_name) <= 0:
                raise ValueError(f"{field_name} must be positive")
