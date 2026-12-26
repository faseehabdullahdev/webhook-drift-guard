"""Unit tests for AsyncDriftStore and sync CLI SQLite helpers."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from webhook_drift_guard.config import SourceConfig
from webhook_drift_guard.models import DriftIssue, DriftKind, DriftReport, DriftSeverity
from webhook_drift_guard.store import (
    AsyncDriftStore,
    read_drift_events_sync,
    read_source_statuses_sync,
)


def _make_source(
    source_id: str = "meta_leads",
    provider: str = "meta",
    target_url: str = "https://agent.example.com/hook",
    fail_open: bool = False,
    max_silence_seconds: int = 60,
) -> SourceConfig:
    return SourceConfig(
        id=source_id,
        provider=provider,
        target_url=target_url,
        fail_open=fail_open,
        max_silence_seconds=max_silence_seconds,
    )


def _make_drift_report(
    source_id: str,
    timestamp: datetime,
    breaking: bool = True,
) -> DriftReport:
    severity = DriftSeverity.BREAKING if breaking else DriftSeverity.NON_BREAKING
    kind = DriftKind.MISSING_REQUIRED if breaking else DriftKind.ADDED_FIELD
    issue = DriftIssue(
        path="lead.email" if breaking else "lead.extra",
        kind=kind,
        severity=severity,
        expected_type="str" if breaking else None,
        actual_type=None if breaking else "str",
        message="Missing required field" if breaking else "Added optional field",
    )
    return DriftReport(
        source_id=source_id,
        has_breaking_drift=breaking,
        has_any_drift=True,
        issues=[issue],
        evaluated_ms=0.42,
        timestamp=timestamp,
    )


async def test_store_init_sync_and_preserve_state(tmp_path: Path) -> None:
    db_path = tmp_path / "wguard.db"
    store = AsyncDriftStore(db_path)
    await store.init_db()
    try:
        src = _make_source()
        await store.sync_sources([src])

        schema = {"type": "object", "required": ["email"], "properties": {"email": "str"}}
        locked = await store.lock_schema_if_unset("meta_leads", schema)
        assert locked is True

        # Second lock attempt must be a no-op
        second = await store.lock_schema_if_unset("meta_leads", {"type": "object"})
        assert second is False
        assert await store.get_locked_schema("meta_leads") == schema

        t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        await store.record_ingest(
            source_id="meta_leads",
            payload_hash="abc123",
            payload_preview='{"email":"a@b.com"}',
            forwarded=True,
            drift_report=None,
            action_taken="forwarded",
            received_at=t0,
        )

        # Re-syncing updated config must preserve locked schema, last_seen_at, and counters
        updated = _make_source(
            target_url="https://agent-v2.example.com/hook",
            fail_open=True,
            max_silence_seconds=120,
        )
        await store.sync_sources([updated])

        status = await store.get_source_status("meta_leads", now=t0 + timedelta(seconds=30))
        assert status is not None
        assert status.target_url == "https://agent-v2.example.com/hook"
        assert status.fail_open is True
        assert status.max_silence_seconds == 120
        assert status.schema_locked is True
        assert status.last_seen_at == t0
        assert status.seconds_since_last_seen == 30.0
        assert status.is_silent is False
        assert status.total_payloads == 1
        assert status.drift_count == 0
        assert status.blocked_count == 0
        assert await store.get_locked_schema("meta_leads") == schema
    finally:
        await store.close()


async def test_record_ingest_updates_counters_drift_events_and_resets_silence(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "wguard.db"
    store = AsyncDriftStore(db_path)
    await store.init_db()
    try:
        await store.sync_sources([_make_source("stripe", "stripe", max_silence_seconds=30)])

        t1 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
        await store.mark_silence_alerted("stripe", t1)
        assert await store.get_silence_alerted_at("stripe") == t1

        # Breaking drift blocked
        t2 = t1 + timedelta(seconds=10)
        report1 = _make_drift_report("stripe", timestamp=t2, breaking=True)
        await store.record_ingest(
            source_id="stripe",
            payload_hash="h1",
            payload_preview='{"broken":true}',
            forwarded=False,
            drift_report=report1,
            action_taken="blocked",
            received_at=t2,
        )

        # Silence alert marker must be cleared on ingest
        assert await store.get_silence_alerted_at("stripe") is None

        # Non-breaking drift forwarded
        t3 = t2 + timedelta(seconds=5)
        report2 = _make_drift_report("stripe", timestamp=t3, breaking=False)
        await store.record_ingest(
            source_id="stripe",
            payload_hash="h2",
            payload_preview='{"ok":true,"extra":"x"}',
            forwarded=True,
            drift_report=report2,
            action_taken="forwarded",
            received_at=t3,
        )

        status = await store.get_source_status("stripe", now=t3 + timedelta(seconds=3))
        assert status is not None
        assert status.total_payloads == 2
        assert status.drift_count == 2
        assert status.blocked_count == 1
        assert status.last_seen_at == t3
        assert status.seconds_since_last_seen == 3.0
        assert status.is_silent is False

        events = await store.list_drift_events(source_id="stripe", limit=10)
        assert len(events) == 2
        assert events[0].timestamp == t3
        assert events[0].has_breaking_drift is False
        assert events[1].timestamp == t2
        assert events[1].has_breaking_drift is True
        assert events[1].issues[0].kind == DriftKind.MISSING_REQUIRED

        all_events = await store.list_drift_events(limit=1)
        assert len(all_events) == 1
        assert all_events[0].timestamp == t3
    finally:
        await store.close()


async def test_heartbeat_silence_calculation_with_and_without_reference_start(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "wguard.db"
    store = AsyncDriftStore(db_path)
    await store.init_db()
    try:
        await store.sync_sources(
            [
                _make_source("alpha", max_silence_seconds=60),
                _make_source("beta", max_silence_seconds=60),
            ]
        )

        start = datetime(2026, 1, 1, 8, 0, 0, tzinfo=UTC)
        now = start + timedelta(seconds=60)

        # Without reference_start and never seen -> elapsed is None, not silent
        statuses_no_ref = await store.list_source_statuses(now=now)
        assert [s.source_id for s in statuses_no_ref] == ["alpha", "beta"]
        assert all(
            s.seconds_since_last_seen is None and s.is_silent is False for s in statuses_no_ref
        )

        # With reference_start -> elapsed reaches threshold -> silent
        statuses_with_ref = await store.list_source_statuses(now=now, reference_start=start)
        assert all(
            s.seconds_since_last_seen == 60.0 and s.is_silent is True for s in statuses_with_ref
        )

        # Record ingest for alpha only; beta stays silent
        await store.record_ingest(
            source_id="alpha",
            payload_hash="hh",
            payload_preview="{}",
            forwarded=True,
            drift_report=None,
            action_taken="forwarded",
            received_at=now - timedelta(seconds=10),
        )
        statuses_after = await store.list_source_statuses(now=now, reference_start=start)
        by_id = {s.source_id: s for s in statuses_after}
        assert by_id["alpha"].seconds_since_last_seen == 10.0
        assert by_id["alpha"].is_silent is False
        assert by_id["beta"].seconds_since_last_seen == 60.0
        assert by_id["beta"].is_silent is True

        assert await store.get_source_status("missing") is None
        assert await store.get_silence_alerted_at("missing") is None
    finally:
        await store.close()


async def test_sync_cli_helpers_read_statuses_and_drift_events(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_test.db"

    # Non-existent DB returns empty lists without creating a stray file
    assert read_source_statuses_sync(db_path) == []
    assert read_drift_events_sync(db_path) == []
    assert not db_path.exists()

    store = AsyncDriftStore(db_path)
    await store.init_db()
    try:
        await store.sync_sources([_make_source("ghl", "gohighlevel", max_silence_seconds=30)])
        t0 = datetime(2026, 1, 1, 9, 0, 0, tzinfo=UTC)
        report = _make_drift_report("ghl", timestamp=t0, breaking=True)
        await store.record_ingest(
            source_id="ghl",
            payload_hash="hash1",
            payload_preview='{"id":1}',
            forwarded=False,
            drift_report=report,
            action_taken="blocked",
            received_at=t0,
        )
    finally:
        await store.close()

    statuses = read_source_statuses_sync(db_path, now=t0 + timedelta(seconds=45))
    assert len(statuses) == 1
    assert statuses[0].source_id == "ghl"
    assert statuses[0].is_silent is True
    assert statuses[0].seconds_since_last_seen == 45.0
    assert statuses[0].blocked_count == 1
    assert statuses[0].drift_count == 1

    events = read_drift_events_sync(db_path, limit=5)
    assert len(events) == 1
    assert events[0].source_id == "ghl"
    assert events[0].has_breaking_drift is True
    assert events[0].evaluated_ms == 0.42
