"""Async SQLite store (aiosqlite) and sync CLI query helpers."""

import asyncio
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from webhook_drift_guard.config import SourceConfig
from webhook_drift_guard.models import DriftIssue, DriftReport, SourceHealthStatus

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sources (
    source_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    target_url TEXT NOT NULL,
    fail_open INTEGER NOT NULL,
    max_silence_seconds INTEGER NOT NULL,
    locked_schema_json TEXT,
    schema_locked_at TEXT,
    last_seen_at TEXT,
    silence_alerted_at TEXT,
    total_payloads INTEGER NOT NULL DEFAULT 0,
    drift_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payload_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    payload_preview TEXT NOT NULL,
    forwarded INTEGER NOT NULL,
    action_taken TEXT NOT NULL,
    has_breaking_drift INTEGER NOT NULL,
    received_at TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);

CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    has_breaking_drift INTEGER NOT NULL,
    issues_json TEXT NOT NULL,
    evaluated_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);
"""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _to_iso(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat()


def _from_iso(value: str | None) -> datetime | None:
    if value is None:
        return None
    return _ensure_utc(datetime.fromisoformat(value))


def _row_to_source_status(
    row: sqlite3.Row | aiosqlite.Row,
    now: datetime,
    reference_start: datetime | None,
) -> SourceHealthStatus:
    last_seen_at = _from_iso(row["last_seen_at"])
    max_silence_seconds = int(row["max_silence_seconds"])
    if last_seen_at is not None:
        elapsed: float | None = (now - last_seen_at).total_seconds()
    elif reference_start is not None:
        elapsed = (now - _ensure_utc(reference_start)).total_seconds()
    else:
        elapsed = None

    is_silent = elapsed is not None and elapsed >= max_silence_seconds
    return SourceHealthStatus(
        source_id=str(row["source_id"]),
        provider=str(row["provider"]),
        target_url=str(row["target_url"]),
        fail_open=bool(row["fail_open"]),
        max_silence_seconds=max_silence_seconds,
        schema_locked=row["locked_schema_json"] is not None,
        last_seen_at=last_seen_at,
        seconds_since_last_seen=elapsed,
        is_silent=is_silent,
        total_payloads=int(row["total_payloads"]),
        drift_count=int(row["drift_count"]),
        blocked_count=int(row["blocked_count"]),
    )


def _row_to_drift_report(row: sqlite3.Row | aiosqlite.Row) -> DriftReport:
    raw_issues = json.loads(str(row["issues_json"]))
    issues = [DriftIssue.model_validate(item) for item in raw_issues]
    timestamp = _from_iso(row["created_at"])
    if timestamp is None:
        timestamp = _utc_now()
    return DriftReport(
        source_id=str(row["source_id"]),
        has_breaking_drift=bool(row["has_breaking_drift"]),
        has_any_drift=len(issues) > 0,
        issues=issues,
        evaluated_ms=float(row["evaluated_ms"]),
        timestamp=timestamp,
    )


class AsyncDriftStore:
    """Persistent async SQLite store for webhook sources, schemas, payloads, and drift events."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection is not open. Call init_db() first.")
        return self._conn

    async def init_db(self) -> None:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = await aiosqlite.connect(str(self.db_path))
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA journal_mode=WAL;")
        await conn.execute("PRAGMA busy_timeout=5000;")
        await conn.execute("PRAGMA foreign_keys=ON;")
        await conn.executescript(_SCHEMA_SQL)
        await conn.commit()
        self._conn = conn

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def sync_sources(self, sources: list[SourceConfig]) -> None:
        conn = self._require_conn()
        now_iso = _to_iso(_utc_now())
        async with self._write_lock:
            try:
                for source in sources:
                    await conn.execute(
                        """
                        INSERT INTO sources (
                            source_id, provider, target_url, fail_open,
                            max_silence_seconds, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(source_id) DO UPDATE SET
                            provider = excluded.provider,
                            target_url = excluded.target_url,
                            fail_open = excluded.fail_open,
                            max_silence_seconds = excluded.max_silence_seconds,
                            updated_at = excluded.updated_at
                        """,
                        (
                            source.id,
                            source.provider,
                            source.target_url,
                            int(source.fail_open),
                            source.max_silence_seconds,
                            now_iso,
                        ),
                    )
                await conn.commit()
            except Exception:
                await conn.rollback()
                raise

    async def get_locked_schema(self, source_id: str) -> dict[str, Any] | None:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT locked_schema_json FROM sources WHERE source_id = ?",
            (source_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None or row["locked_schema_json"] is None:
            return None
        return json.loads(str(row["locked_schema_json"]))

    async def lock_schema_if_unset(
        self,
        source_id: str,
        schema: dict[str, Any],
        locked_at: datetime | None = None,
    ) -> bool:
        conn = self._require_conn()
        ts = _to_iso(locked_at or _utc_now())
        schema_json = json.dumps(schema, sort_keys=True)
        async with self._write_lock:
            try:
                async with conn.execute(
                    """
                    UPDATE sources
                    SET locked_schema_json = ?, schema_locked_at = ?, updated_at = ?
                    WHERE source_id = ? AND locked_schema_json IS NULL
                    """,
                    (schema_json, ts, ts, source_id),
                ) as cursor:
                    rowcount = cursor.rowcount
                await conn.commit()
                return rowcount > 0
            except Exception:
                await conn.rollback()
                raise

    async def record_ingest(
        self,
        source_id: str,
        payload_hash: str,
        payload_preview: str,
        forwarded: bool,
        drift_report: DriftReport | None,
        action_taken: str,
        received_at: datetime | None = None,
    ) -> None:
        conn = self._require_conn()
        ts = _to_iso(received_at or _utc_now())
        has_any_drift = bool(drift_report and drift_report.has_any_drift)
        has_breaking_drift = bool(drift_report and drift_report.has_breaking_drift)
        drift_inc = 1 if has_any_drift else 0
        blocked_inc = 1 if action_taken == "blocked" else 0
        async with self._write_lock:
            try:
                await conn.execute(
                    """
                    UPDATE sources
                    SET last_seen_at = ?,
                        silence_alerted_at = NULL,
                        total_payloads = total_payloads + 1,
                        drift_count = drift_count + ?,
                        blocked_count = blocked_count + ?,
                        updated_at = ?
                    WHERE source_id = ?
                    """,
                    (ts, drift_inc, blocked_inc, ts, source_id),
                )
                await conn.execute(
                    """
                    INSERT INTO payload_history (
                        source_id, payload_hash, payload_preview,
                        forwarded, action_taken, has_breaking_drift, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_id,
                        payload_hash,
                        payload_preview,
                        int(forwarded),
                        action_taken,
                        int(has_breaking_drift),
                        ts,
                    ),
                )
                if has_any_drift and drift_report is not None:
                    issues_json = json.dumps(
                        [issue.model_dump(mode="json") for issue in drift_report.issues]
                    )
                    await conn.execute(
                        """
                        INSERT INTO drift_events (
                            source_id, has_breaking_drift, issues_json, evaluated_ms, created_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            source_id,
                            int(has_breaking_drift),
                            issues_json,
                            drift_report.evaluated_ms,
                            ts,
                        ),
                    )
                await conn.commit()
            except Exception:
                await conn.rollback()
                raise

    async def get_source_status(
        self,
        source_id: str,
        now: datetime | None = None,
        reference_start: datetime | None = None,
    ) -> SourceHealthStatus | None:
        conn = self._require_conn()
        current = _ensure_utc(now or _utc_now())
        async with conn.execute(
            """
            SELECT source_id, provider, target_url, fail_open, max_silence_seconds,
                   locked_schema_json, last_seen_at, total_payloads, drift_count, blocked_count
            FROM sources
            WHERE source_id = ?
            """,
            (source_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return _row_to_source_status(row, current, reference_start)

    async def list_source_statuses(
        self,
        now: datetime | None = None,
        reference_start: datetime | None = None,
    ) -> list[SourceHealthStatus]:
        conn = self._require_conn()
        current = _ensure_utc(now or _utc_now())
        async with conn.execute(
            """
            SELECT source_id, provider, target_url, fail_open, max_silence_seconds,
                   locked_schema_json, last_seen_at, total_payloads, drift_count, blocked_count
            FROM sources
            ORDER BY source_id ASC
            """
        ) as cursor:
            rows = await cursor.fetchall()
        return [_row_to_source_status(row, current, reference_start) for row in rows]

    async def get_silence_alerted_at(self, source_id: str) -> datetime | None:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT silence_alerted_at FROM sources WHERE source_id = ?",
            (source_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return _from_iso(row["silence_alerted_at"])

    async def mark_silence_alerted(self, source_id: str, alerted_at: datetime) -> None:
        conn = self._require_conn()
        ts = _to_iso(alerted_at)
        async with self._write_lock:
            await conn.execute(
                """
                UPDATE sources
                SET silence_alerted_at = ?, updated_at = ?
                WHERE source_id = ?
                """,
                (ts, ts, source_id),
            )
            await conn.commit()

    async def list_drift_events(
        self,
        source_id: str | None = None,
        limit: int = 50,
    ) -> list[DriftReport]:
        conn = self._require_conn()
        if source_id is not None:
            query = """
                SELECT source_id, has_breaking_drift, issues_json, evaluated_ms, created_at
                FROM drift_events
                WHERE source_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ?
            """
            params: tuple[Any, ...] = (source_id, limit)
        else:
            query = """
                SELECT source_id, has_breaking_drift, issues_json, evaluated_ms, created_at
                FROM drift_events
                ORDER BY created_at DESC, id DESC
                LIMIT ?
            """
            params = (limit,)

        async with conn.execute(query, params) as cursor:
            rows = await cursor.fetchall()
        return [_row_to_drift_report(row) for row in rows]


def read_source_statuses_sync(
    db_path: str | Path,
    now: datetime | None = None,
) -> list[SourceHealthStatus]:
    """Read source health statuses synchronously for CLI commands."""
    path = Path(db_path)
    if not path.exists():
        return []
    current = _ensure_utc(now or _utc_now())
    with closing(sqlite3.connect(str(path))) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        rows = conn.execute(
            """
            SELECT source_id, provider, target_url, fail_open, max_silence_seconds,
                   locked_schema_json, last_seen_at, total_payloads, drift_count, blocked_count
            FROM sources
            ORDER BY source_id ASC
            """
        ).fetchall()
    return [_row_to_source_status(row, current, reference_start=None) for row in rows]


def read_drift_events_sync(
    db_path: str | Path,
    limit: int = 20,
) -> list[DriftReport]:
    """Read recent drift events synchronously for CLI commands."""
    path = Path(db_path)
    if not path.exists():
        return []
    with closing(sqlite3.connect(str(path))) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        rows = conn.execute(
            """
            SELECT source_id, has_breaking_drift, issues_json, evaluated_ms, created_at
            FROM drift_events
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [_row_to_drift_report(row) for row in rows]
