"""
Anthardrishti v5 — Observation context.

ObservationContext is a single bundle of already-constructed module
instances (database, snapshot manager, drift detector, etc.) that gets
passed around the observatory layer instead of each component
re-importing and re-instantiating its own dependencies.

This is pure wiring — it contains no observation logic of its own.
"""
from __future__ import annotations

from dataclasses import dataclass

from netradar.history.change_log import ChangeLog
from netradar.history.time_series import TimeSeriesStore
from netradar.investigation.network_history import NetworkHistoryAnalyser
from netradar.reporting.generator import ReportGenerator
from netradar.storage.database import Database
from netradar.topology.drift_detector import TopologyDriftDetector
from netradar.topology.snapshot import SnapshotManager
from netradar.utils.logging import get_logger


@dataclass
class ObservationContext:
    """
    Shared, pre-wired set of module instances for one observatory session.

    Construct once via :meth:`build`, then pass the same context into every
    :class:`~netradar.observatory.engine.ObservationCycle` run for the
    lifetime of the process.
    """

    db: Database
    change_log: ChangeLog
    time_series: TimeSeriesStore
    snapshot_mgr: SnapshotManager
    drift_detector: TopologyDriftDetector
    history: NetworkHistoryAnalyser
    reporter: ReportGenerator

    @classmethod
    def build(cls, db_path: str) -> "ObservationContext":
        """
        Construct a fully-wired ObservationContext from a database path.

        Args:
            db_path: Path to the SQLite database (created if absent).
        """
        log = get_logger("observatory.context")
        db = Database(db_path)
        change_log = ChangeLog(db)
        ctx = cls(
            db=db,
            change_log=change_log,
            time_series=TimeSeriesStore(db),
            snapshot_mgr=SnapshotManager(db),
            drift_detector=TopologyDriftDetector(change_log=change_log),
            history=NetworkHistoryAnalyser(db),
            reporter=ReportGenerator(db),
        )
        log.info("ObservationContext built — database: %s", db.db_path)
        return ctx
