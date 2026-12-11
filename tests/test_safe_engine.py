from __future__ import annotations

import unittest

from dhcp_lease_rebind_validator.config import ValidatorConfig
from dhcp_lease_rebind_validator.engine import SafeDhcpAuthority
from dhcp_lease_rebind_validator.models import (
    AddressPool,
    AuthorityState,
    Lease,
    RelayBinding,
    ServerState,
)
from dhcp_lease_rebind_validator.scenario import build_incident_bootstrap, run_incident_scenario


def minimal_engine() -> SafeDhcpAuthority:
    engine = SafeDhcpAuthority(ValidatorConfig())
    binding = RelayBinding(
        relay_id="relay-test", tenant_id="tenant-test", network_id="net-test",
        link_id="link-test", relay_address="172.30.0.1", giaddr="10.30.0.1",
        circuit_id="eth0", remote_id="remote-test", segment="10.30.0.0/24",
        pool_id="pool-test",
    )
    pool = AddressPool(
        pool_id="pool-test", tenant_id="tenant-test", network_id="net-test",
        link_id="link-test", cidr="10.30.0.0/24", gateway="10.30.0.1",
        start_ip="10.30.0.10", end_ip="10.30.0.30",
    )
    engine.add_relay_binding(binding)
    engine.add_pool(pool)
    engine.add_server(ServerState(server_id="server-test", address="10.255.0.1", status="ACTIVE", epoch=1))
    engine.add_authority(AuthorityState(link_id="link-test", server_id="server-test", epoch=1))
    return engine


def relay_fields(relay_id: str = "relay-test") -> dict[str, str]:
    return {
        "relay_id": relay_id,
        "relay_address": "172.30.0.1",
        "giaddr": "10.30.0.1",
        "circuit_id": "eth0",
        "remote_id": "remote-test",
    }


class SafeEngineTests(unittest.TestCase):
    def test_reused_labels_without_relay_identity_are_ambiguous(self) -> None:
        engine = SafeDhcpAuthority.from_bootstrap(build_incident_bootstrap())
        outcome = engine.handle({
            "event_id": "ambiguous", "at": 10, "type": "message",
            "message_type": "DISCOVER", "server_id": "server-new",
            "giaddr": "10.0.0.1", "circuit_id": "ETH/1",
            "mac": "aa:bb:cc:00:00:40", "client_id": "ambiguous-client", "xid": 1,
        })
        self.assertFalse(outcome.accepted)
        self.assertEqual(outcome.code, "AMBIGUOUS_REUSED_RELAY_LABELS")
        self.assertEqual(len(engine.offers), 0)

    def test_trusted_relay_id_disambiguates_reused_labels(self) -> None:
        engine = SafeDhcpAuthority.from_bootstrap(build_incident_bootstrap())
        outcome = engine.handle({
            "event_id": "link-b-discover", "at": 10, "type": "message",
            "message_type": "DISCOVER", "server_id": "server-b",
            "relay_id": "relay-b", "relay_address": "172.17.0.1",
            "giaddr": "10.0.0.1", "circuit_id": "ETH/1", "remote_id": "remote-b",
            "mac": "aa:bb:cc:00:00:41", "client_id": "link-b-client", "xid": 2,
        })
        self.assertTrue(outcome.accepted, outcome.message)
        self.assertEqual(outcome.link_id, "link-b")
        self.assertEqual(outcome.response_ip, "10.0.0.22")

    def test_offer_claim_serializes_concurrent_probe_race(self) -> None:
        engine = minimal_engine()
        rho = engine.handle({
            "event_id": "rho-discover", "at": 1, "type": "message",
            "message_type": "DISCOVER", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:10", "client_id": "rho", "xid": 1,
            "requested_ip": "10.30.0.10", "offer_id": "offer-rho", "lease_id": "lease-rho",
        })
        self.assertEqual(rho.response_ip, "10.30.0.10")
        engine.handle({
            "event_id": "rho-probe", "at": 2, "type": "probe", **relay_fields(),
            "mac": "aa:bb:cc:00:00:10", "client_id": "rho", "address": "10.30.0.10",
            "result": "NO_CONFLICT",
        })
        engine.handle({
            "event_id": "sigma-probe", "at": 3, "type": "probe", **relay_fields(),
            "mac": "aa:bb:cc:00:00:11", "client_id": "sigma", "address": "10.30.0.10",
            "result": "NO_CONFLICT",
        })
        sigma = engine.handle({
            "event_id": "sigma-discover", "at": 4, "type": "message",
            "message_type": "DISCOVER", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:11", "client_id": "sigma", "xid": 2,
        })
        self.assertEqual(sigma.response_ip, "10.30.0.11")
        rho_ack = engine.handle({
            "event_id": "rho-request", "at": 5, "type": "message",
            "message_type": "REQUEST", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:10", "client_id": "rho", "xid": 1,
            "requested_ip": "10.30.0.10", "offer_id": "offer-rho", "lease_id": "lease-rho",
        })
        sigma_ack = engine.handle({
            "event_id": "sigma-request", "at": 6, "type": "message",
            "message_type": "REQUEST", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:11", "client_id": "sigma", "xid": 2,
            "requested_ip": "10.30.0.11", "offer_id": sigma.offer_id,
            "lease_id": sigma.lease_id,
        })
        self.assertEqual(rho_ack.response_type, "ACK")
        self.assertEqual(sigma_ack.response_type, "ACK")
        self.assertEqual(engine.audit_invariants(), [])

    def test_decline_requires_original_identity(self) -> None:
        engine = minimal_engine()
        engine.add_lease(Lease(
            lease_id="lease-a", link_id="link-test", pool_id="pool-test",
            tenant_id="tenant-test", mac="aa:bb:cc:00:00:01", client_id="client-a",
            address="10.30.0.10", state="ACTIVE", revision=1, expires_at=3600,
            owner_server_id="server-test",
        ))
        wrong = engine.handle({
            "event_id": "wrong-decline", "at": 10, "type": "message",
            "message_type": "DECLINE", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:02", "client_id": "client-b",
            "requested_ip": "10.30.0.10",
        })
        self.assertEqual(wrong.code, "DECLINE_NOT_ORIGINAL_BINDING")
        self.assertEqual(engine.leases["lease-a"].state, "ACTIVE")
        correct = engine.handle({
            "event_id": "correct-decline", "at": 11, "type": "message",
            "message_type": "DECLINE", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:01", "client_id": "client-a",
            "requested_ip": "10.30.0.10", "lease_id": "lease-a",
        })
        self.assertEqual(correct.code, "DECLINE_LEASE_QUARANTINED")
        self.assertEqual(engine.leases["lease-a"].state, "DECLINED")
        self.assertEqual(engine._claim("link-test", "10.30.0.10").state, "DECLINED")

    def test_stale_generation_release_is_rejected(self) -> None:
        engine = minimal_engine()
        engine.add_lease(Lease(
            lease_id="lease-a", link_id="link-test", pool_id="pool-test",
            tenant_id="tenant-test", mac="aa:bb:cc:00:00:01", client_id="client-a",
            address="10.30.0.10", state="ACTIVE", generation=1, revision=1,
            expires_at=3600, owner_server_id="server-test",
        ))
        renew = engine.handle({
            "event_id": "renew", "at": 100, "type": "message",
            "message_type": "REQUEST", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:01", "client_id": "client-a", "xid": 1,
            "client_state": "RENEW", "ciaddr": "10.30.0.10",
            "lease_id": "lease-a", "lease_generation": 1,
        })
        self.assertEqual(renew.response_type, "ACK")
        stale_release = engine.handle({
            "event_id": "stale-release", "at": 101, "type": "message",
            "message_type": "RELEASE", "server_id": "server-test", **relay_fields(),
            "mac": "aa:bb:cc:00:00:01", "client_id": "client-a",
            "ciaddr": "10.30.0.10", "lease_id": "lease-a", "lease_generation": 0,
        })
        self.assertEqual(stale_release.code, "RELEASE_GENERATION_STALE")
        self.assertEqual(engine.leases["lease-a"].state, "ACTIVE")

    def test_lease_map_cap_is_enforced(self) -> None:
        engine = SafeDhcpAuthority(ValidatorConfig(max_leases=1, lease_bytes=10_000_000))
        engine.add_lease(Lease(
            lease_id="lease-1", link_id="link", pool_id="pool", tenant_id="t",
            mac="aa:bb:cc:00:00:01", client_id="c1", address="10.0.0.1",
            expires_at=1,
        ))
        with self.assertRaises(Exception):
            engine.add_lease(Lease(
                lease_id="lease-2", link_id="link", pool_id="pool", tenant_id="t",
                mac="aa:bb:cc:00:00:02", client_id="c2", address="10.0.0.2",
                expires_at=1,
            ))

    def test_full_incident_scenario_passes_all_checks(self) -> None:
        report = run_incident_scenario()
        self.assertTrue(report["passed"], msg=str([
            check for check in report["checks"] if not check["passed"]
        ]))
        self.assertEqual(report["safe"]["invariant_violations"], [])
        self.assertTrue(report["naive_negative_control"]["reproduced"])
        self.assertGreaterEqual(len(report["checks"]), 13)


if __name__ == "__main__":
    unittest.main()
