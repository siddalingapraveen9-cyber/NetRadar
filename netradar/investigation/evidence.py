"""
Anthardrishti v5 — Evidence preservation.

Every network change is represented as an :class:`EvidenceRecord` that preserves:
  - timestamp
  - source (what generated the evidence)
  - evidence_type (category)
  - payload (full change dict)
  - hash (SHA-256 integrity seal)

Evidence records support JSON export and re-import for archival.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.storage.models import NetworkChange, TopologySnapshot
from netradar.utils.errors import InvestigationError
from netradar.utils.logging import get_logger

log = get_logger("investigation.evidence")


@dataclass
class EvidenceRecord:
    """
    A single piece of preserved network evidence.

    Attributes
    ----------
    timestamp:
        When the evidence was observed.
    source:
        What generated the evidence (e.g. ``"drift_detector"``, ``"scan"``).
    evidence_type:
        Category string matching ``NetworkChange.change_type``.
    payload:
        Full serialised change dict (JSON-safe).
    hash:
        SHA-256 hex digest of the serialised payload for integrity verification.
    snapshot_id:
        UUID of the snapshot where this change was detected (may be ``None``).
    snapshot_created:
        Timestamp of the linked snapshot (may be ``None``).
    snapshot_checksum:
        Checksum of the linked snapshot (may be ``None``).
    """

    timestamp: datetime
    source: str
    evidence_type: str
    payload: dict[str, Any]
    hash: str
    snapshot_id: Optional[str] = None
    snapshot_created: Optional[datetime] = None
    snapshot_checksum: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict (suitable for archival export)."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "evidence_type": self.evidence_type,
            "payload": self.payload,
            "hash": self.hash,
            "snapshot_id": self.snapshot_id,
            "snapshot_created": (
                self.snapshot_created.isoformat() if self.snapshot_created else None
            ),
            "snapshot_checksum": self.snapshot_checksum,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EvidenceRecord":
        """Re-import an evidence record from a previously exported dict."""
        d = dict(d)
        d["timestamp"] = datetime.fromisoformat(d["timestamp"])
        if d.get("snapshot_created"):
            d["snapshot_created"] = datetime.fromisoformat(d["snapshot_created"])
        return cls(**d)

    def verify(self) -> bool:
        """
        Verify the integrity of this record by re-computing the payload hash.

        Returns:
            ``True`` if the hash matches, ``False`` if the record has been tampered with.
        """
        expected = _hash_payload(self.payload)
        return self.hash == expected


def _hash_payload(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


class EvidenceCollector:
    """
    Build and export :class:`EvidenceRecord` objects from :class:`NetworkChange` events.

    Each record links the change to its originating snapshot for full
    forensic traceability.
    """

    def __init__(self, db: Database, source: str = "netradar") -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
            source: Label identifying the evidence source (default ``"netradar"``).
        """
        self._db = db
        self.source = source

    # ── Build ─────────────────────────────────────────────────────────────────

    def build(self, change: NetworkChange) -> EvidenceRecord:
        """
        Build an :class:`EvidenceRecord` from a single :class:`NetworkChange`.

        Fetches the linked snapshot from the database if available.

        Args:
            change: :class:`~netradar.storage.models.NetworkChange` to wrap.
        """
        snap: Optional[TopologySnapshot] = None
        if change.snapshot_id:
            snap = self._db.get_snapshot(change.snapshot_id)

        payload = change.to_dict()
        return EvidenceRecord(
            timestamp=change.observed_at,
            source=self.source,
            evidence_type=change.change_type,
            payload=payload,
            hash=_hash_payload(payload),
            snapshot_id=change.snapshot_id,
            snapshot_created=snap.created_at if snap else None,
            snapshot_checksum=snap.checksum if snap else None,
        )

    def build_set(self, changes: list[NetworkChange]) -> list[EvidenceRecord]:
        """
        Build evidence records for a batch of changes, batching snapshot lookups.

        Args:
            changes: List of :class:`~netradar.storage.models.NetworkChange` objects.
        """
        # Pre-fetch unique snapshots in one pass
        snap_ids = {c.snapshot_id for c in changes if c.snapshot_id}
        snap_cache: dict[str, TopologySnapshot] = {}
        for sid in snap_ids:
            s = self._db.get_snapshot(sid)
            if s:
                snap_cache[sid] = s

        records: list[EvidenceRecord] = []
        for change in changes:
            snap = snap_cache.get(change.snapshot_id) if change.snapshot_id else None
            payload = change.to_dict()
            records.append(EvidenceRecord(
                timestamp=change.observed_at,
                source=self.source,
                evidence_type=change.change_type,
                payload=payload,
                hash=_hash_payload(payload),
                snapshot_id=change.snapshot_id,
                snapshot_created=snap.created_at if snap else None,
                snapshot_checksum=snap.checksum if snap else None,
            ))
        return records

    # ── Export / import ───────────────────────────────────────────────────────

    def export_json(self, records: list[EvidenceRecord], indent: int = 2) -> str:
        """
        Serialise a list of evidence records to a JSON string.

        Args:
            records: Evidence records to export.
            indent: JSON indentation level.
        """
        return json.dumps(
            [r.to_dict() for r in records],
            indent=indent,
            default=str,
        )

    def import_json(self, data: str) -> list[EvidenceRecord]:
        """
        Deserialise evidence records from a previously exported JSON string.

        Args:
            data: JSON string as produced by :meth:`export_json`.

        Raises:
            :class:`~netradar.utils.errors.InvestigationError` on parse failure.
        """
        try:
            raw = json.loads(data)
            return [EvidenceRecord.from_dict(d) for d in raw]
        except Exception as exc:
            raise InvestigationError(f"Failed to import evidence: {exc}") from exc

    # ── Convenience queries ───────────────────────────────────────────────────

    def for_device(self, ip: str, limit: int = 500) -> list[EvidenceRecord]:
        """Return evidence records for all changes related to a device IP."""
        changes = self._db.get_recent_changes(entity_id=ip, limit=limit)
        return self.build_set(changes)

    def for_snapshot_pair(
        self, from_snapshot_id: str, to_snapshot_id: str
    ) -> list[EvidenceRecord]:
        """Return evidence for all changes detected in a snapshot comparison."""
        changes = self._db.get_changes_for_snapshot(to_snapshot_id)
        return self.build_set(changes)
