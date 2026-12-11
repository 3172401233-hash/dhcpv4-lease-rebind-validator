"""Deterministic DHCPv4 relay-switch lease authority validator.

All packets, probes and replication messages in this package are simulated
events. The package never opens UDP sockets or sends real DHCP traffic.
"""

from .acceptance import run_acceptance
from .config import ValidatorConfig
from .engine import SafeDhcpAuthority
from .naive import NaiveDhcpCluster
from .scenario import build_incident_script, run_incident_scenario

__version__ = "1.0.0"

__all__ = [
    "SafeDhcpAuthority",
    "NaiveDhcpCluster",
    "ValidatorConfig",
    "build_incident_script",
    "run_incident_scenario",
    "run_acceptance",
    "__version__",
]
