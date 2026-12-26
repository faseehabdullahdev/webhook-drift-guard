"""Unit tests for the background heartbeat monitor and alert dispatcher."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from webhook_drift_guard.config import SourceConfig, WGuardConfig
from webhook_drift_guard.heartbeat import HeartbeatMonitor, dispatch_alert
from webhook_drift_guard.models import AlertPayload
from webhook_drift_guard.store import AsyncDriftStore


def _make_config(db_path: Path, alert_urls: list[str], max_silence: int = 60) -> WGuardConfig:
    return WGuardConfig(
        database_path=str(db_path),
        heartbeat_check_interval_seconds=0.05,
        global_alert_webhook_urls=alert_urls,
        sources=[
            SourceConfig(
                id="meta_leads",
                provider="meta",
                target_url="http://downstream.local/hook",
                max_silence_seconds=max_silence,
            )
        ],
    )


async def test_flags_silent_source_deduplicates_and_rearms(tmp_path: Path) -> None:
    db_path = tmp_path / "hb.db"
    received: list[dict[str, object]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    cfg = _make_config(db_path, ["http://alerts.local/slack"], max_silence=60)
    store = AsyncDriftStore(db_path)
    await store.init_db()
    await store.sync_sources(cfg.sources)
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await store.record_ingest(
                source_id="meta_leads",
                payload_hash="h1",
                payload_preview="{}",
                forwarded=True,
                drift_report=None,
                action_taken="forwarded",
                received_at=t0,
            )
            monitor = HeartbeatMonitor(cfg, store, client, started_at=t0)

            # Still healthy at t0 + 30s.
            assert await monitor.check_once(now=t0 + timedelta(seconds=30)) == []
            assert received == []

            # Silent past max_silence_seconds at t0 + 61s.
            alerts = await monitor.check_once(now=t0 + timedelta(seconds=61))
            assert len(alerts) == 1
            assert alerts[0].alert_type == "heartbeat_silence"
            assert alerts[0].source_id == "meta_leads"
            assert alerts[0].severity == "critical"
            assert alerts[0].action_taken == "silence_detected"
            assert len(received) == 1
            assert received[0]["source_id"] == "meta_leads"

            # Repeated check while still silent is deduplicated.
            assert await monitor.check_once(now=t0 + timedelta(seconds=90)) == []
            assert len(received) == 1

            # New webhook arrives, clearing silence_alerted_at and re-arming alerts.
            t_recover = t0 + timedelta(seconds=100)
            await store.record_ingest(
                source_id="meta_leads",
                payload_hash="h2",
                payload_preview="{}",
                forwarded=True,
                drift_report=None,
                action_taken="forwarded",
                received_at=t_recover,
            )

            # Goes silent again past max_silence_seconds after recovery.
            alerts_again = await monitor.check_once(now=t_recover + timedelta(seconds=65))
            assert len(alerts_again) == 1
            assert len(received) == 2
    finally:
        await store.close()


async def test_unseen_source_measured_from_started_at(tmp_path: Path) -> None:
    db_path = tmp_path / "unseen.db"
    received: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        received.append(str(request.url))
        return httpx.Response(204)

    cfg = _make_config(db_path, ["http://alerts.local/discord"], max_silence=120)
    store = AsyncDriftStore(db_path)
    await store.init_db()
    await store.sync_sources(cfg.sources)
    start = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            monitor = HeartbeatMonitor(cfg, store, client, started_at=start)
            assert await monitor.check_once(now=start + timedelta(seconds=119)) == []
            alerts = await monitor.check_once(now=start + timedelta(seconds=120))
            assert len(alerts) == 1
            assert alerts[0].silence_seconds == 120.0
            assert "never seen" in alerts[0].summary
            assert received == ["http://alerts.local/discord"]
    finally:
        await store.close()


async def test_survives_dead_alert_endpoint(tmp_path: Path) -> None:
    db_path = tmp_path / "dead_alert.db"
    calls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "dead" in str(request.url):
            raise httpx.ConnectError("connection refused", request=request)
        if "error500" in str(request.url):
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"ok": True})

    urls = [
        "http://dead.local/hook",
        "http://error500.local/hook",
        "http://alive.local/hook",
    ]
    alert = AlertPayload(
        alert_type="heartbeat_silence",
        source_id="meta_leads",
        severity="critical",
        summary="Silent",
        text="[CRITICAL] Silent",
        content="[CRITICAL] Silent",
        action_taken="silence_detected",
        silence_seconds=120.0,
        max_silence_seconds=60,
        timestamp=datetime(2026, 1, 1, 12, 2, 0, tzinfo=UTC),
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        delivered = await dispatch_alert(client, urls, alert)
        assert delivered == ["http://alive.local/hook"]
        assert calls == urls

        cfg = _make_config(db_path, urls, max_silence=10)
        store = AsyncDriftStore(db_path)
        await store.init_db()
        await store.sync_sources(cfg.sources)
        start = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        try:
            monitor = HeartbeatMonitor(cfg, store, client, started_at=start)
            alerts = await monitor.check_once(now=start + timedelta(seconds=15))
            assert len(alerts) == 1
            await monitor.start()
            await monitor.stop()
        finally:
            await store.close()
