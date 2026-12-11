from __future__ import annotations

import unittest

from dhcp_lease_rebind_validator.bounded import BoundedMap, BoundedRing
from dhcp_lease_rebind_validator.errors import CapacityExceeded
from dhcp_lease_rebind_validator.identity import (
    address_key,
    client_identity_key,
    normalize_mac,
    percentile,
)


class BoundedContainerTests(unittest.TestCase):
    def test_map_entry_cap_is_hard(self) -> None:
        registry = BoundedMap("leases", max_entries=1, max_bytes=10_000)
        registry.put("lease-1", {"address": "10.0.0.1"})
        with self.assertRaises(CapacityExceeded):
            registry.put("lease-2", {"address": "10.0.0.2"})
        self.assertEqual(len(registry), 1)
        self.assertTrue(registry.usage()["within_caps"])

    def test_map_byte_cap_is_hard_on_new_key(self) -> None:
        registry = BoundedMap("offers", max_entries=10, max_bytes=260)
        registry.put("offer-1", "x")
        with self.assertRaises(CapacityExceeded):
            registry.put("offer-2", "y")

    def test_map_replace_accounts_bytes(self) -> None:
        registry = BoundedMap("state", max_entries=2, max_bytes=500)
        registry.put("key", "a")
        registry.put("key", "b" * 10)
        usage = registry.usage()
        self.assertEqual(usage["entries"], 1)
        self.assertLessEqual(usage["peak_bytes"], 500)

    def test_ring_evicts_old_records_and_stays_bounded(self) -> None:
        ring = BoundedRing("probes", max_entries=3, max_bytes=10_000)
        for index in range(10):
            ring.append({"probe_id": f"probe-{index}", "index": index})
        self.assertEqual(len(ring), 3)
        self.assertEqual(ring.evicted, 7)
        self.assertTrue(ring.usage()["within_caps"])
        self.assertEqual([item["index"] for item in ring.snapshot()], [7, 8, 9])


class IdentityTests(unittest.TestCase):
    def test_mac_normalization_accepts_dash_and_colon(self) -> None:
        self.assertEqual(normalize_mac("AA-BB-CC-00-00-01"), "aa:bb:cc:00:00:01")
        self.assertEqual(normalize_mac("aa:bb:cc:00:00:01"), "aa:bb:cc:00:00:01")
        with self.assertRaises(ValueError):
            normalize_mac("not-a-mac")

    def test_reused_labels_are_namespaced_by_link(self) -> None:
        mac = "aa:bb:cc:00:00:01"
        key_a = client_identity_key("link-a", mac, "client-a")
        key_b = client_identity_key("link-b", mac, "client-b")
        self.assertNotEqual(key_a, key_b)
        self.assertNotEqual(address_key("link-a", "10.0.0.20"), address_key("link-b", "10.0.0.20"))

    def test_percentile(self) -> None:
        self.assertEqual(percentile([1.0, 2.0, 3.0, 4.0], 0.5), 2.5)
        self.assertEqual(percentile([7.0], 0.99), 7.0)


if __name__ == "__main__":
    unittest.main()
