from __future__ import annotations


class DhcpValidatorError(Exception):
    """Base class for validator configuration and execution errors."""


class CapacityExceeded(DhcpValidatorError):
    """A bounded registry reached its entry-count or byte budget."""


class ConfigurationError(DhcpValidatorError):
    """Configuration or bootstrap data is invalid."""


class ScriptError(DhcpValidatorError):
    """A replay script or event payload is invalid."""
