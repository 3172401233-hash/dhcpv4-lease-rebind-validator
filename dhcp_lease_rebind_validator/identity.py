from __future__ import annotations

import ipaddress
import re
import random
from typing import Iterable, Sequence

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}$")


def normalize_mac(mac: str) -> str:
    if not isinstance(mac, str) or not mac.strip():
        raise ValueError("MAC address is required")
    value = mac.strip().lower().replace("-", ":")
    if not _MAC_RE.match(value):
        raise ValueError(f"invalid MAC address: {mac!r}")
    return value


def normalize_client_id(client_id: str) -> str:
    if client_id is None:
        return ""
    value = str(client_id).strip()
    if not value:
        raise ValueError("client-id must not be empty")
    return value


def client_identity_key(link_id: str, mac: str, client_id: str) -> str:
    return f"{link_id}\0{normalize_mac(mac)}\0{normalize_client_id(client_id)}"


def link_mac_key(link_id: str, mac: str) -> str:
    return f"{link_id}\0{normalize_mac(mac)}"


def address_key(link_id: str, address: str) -> str:
    return f"{link_id}\0{normalize_ip(address)}"


def normalize_ip(address: str) -> str:
    return str(ipaddress.ip_address(str(address).strip()))


def ip_int(address: str) -> int:
    return int(ipaddress.ip_address(normalize_ip(address)))


def iter_ip_range(start: str, end: str) -> Iterable[str]:
    first = ip_int(start)
    last = ip_int(end)
    if first > last:
        raise ValueError(f"invalid address range: {start} > {end}")
    for value in range(first, last + 1):
        yield str(ipaddress.ip_address(value))


def ip_in_cidr(address: str, cidr: str) -> bool:
    return ipaddress.ip_address(normalize_ip(address)) in ipaddress.ip_network(
        cidr, strict=False
    )


def deterministic_rng(seed: int) -> random.Random:
    return random.Random(seed)


def percentile(values: Sequence[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * percent
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return float(ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction)


def format_percent(value: float) -> str:
    return f"{value * 100:.3f}%"


def short_id(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)[:80]
