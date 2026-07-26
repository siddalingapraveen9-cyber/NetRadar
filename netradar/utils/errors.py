"""
Anthardrishti v5 — Custom exception hierarchy.

All exceptions derive from NetRadarError for unified catch-all handling.
"""


class NetRadarError(Exception):
    """Base exception for all Anthardrishti errors."""


class DatabaseError(NetRadarError):
    """Raised when a database operation fails."""


class SnapshotError(NetRadarError):
    """Raised when snapshot creation, loading, or comparison fails."""


class TelemetryError(NetRadarError):
    """Raised when a telemetry collection operation fails."""


class InvestigationError(NetRadarError):
    """Raised when a historical investigation query cannot be completed."""
