"""End-to-end drift detection tests wiring the proxy directly to the mock downstream app."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from demo.mock_downstream import create_mock_downstream_app

from webhook_drift_guard.config import SourceConfig, WGuardConfig
from webhook_drift_guard.proxy import create_app

MOCK_BASE_URL = "http://mock-downstream"
MOCK_WEBHOOK_URL = f"{MOCK_BASE_URL}/agent/webhook"
MOCK_ALERT_URL = f"{MOCK_BASE_URL}/alerts"

META_LEAD_BASELINE: dict[str, Any] = {
    "lead_id": "meta_lead_1001",
    "form_id": "form_ai_demo",
    "email": "ada@example.com",
    "phone": "+1-555-0100",
    "budget": 5000,
    "campaign": {"id": "cmp_1", "name": "Summer Leads"},
}

META_LEAD_DRIFTED: dict[str, Any] = {
    "lead_id": "meta_lead_1002",
    "form_id": "form_ai_demo",
    # Missing required key: email
    "phone": None,  # Unexpected null
    "budget": "five-thousand",  # Type change: int -> str
    "campaign": {"id": "cmp_1", "name": "Summer Leads"},
}


def _make_config(db_path: Path, sources: list[SourceConfig]) -> WGuardConfig:
    return WGuardConfig(
        database_path=str(db_path),
        global_alert_webhook_urls=[MOCK_ALERT_URL],
        sources=sources,
    )


async def test_e2e_valid_payload_locks_schema_and_forwards_cleanly(tmp_path: Path) -> None:
    """Flow 1: First valid Meta Lead Ads payload locks schema, forwards, and emits no alerts."""
    mock_app = create_mock_downstream_app()
    cfg = _make_config(
        tmp_path / "e2e_flow1.db",
        sources=[
            SourceConfig(
                id="meta_leads",
                provider="meta",
                target_url=MOCK_WEBHOOK_URL,
                fail_open=False,
            )
        ],
    )

    mock_transport = httpx.ASGITransport(app=mock_app)
    async with httpx.AsyncClient(
        transport=mock_transport, base_url=MOCK_BASE_URL
    ) as downstream_client:
        proxy_app = create_app(cfg, http_client=downstream_client, start_heartbeat=False)
        async with proxy_app.router.lifespan_context(proxy_app):
            proxy_transport = httpx.ASGITransport(app=proxy_app)
            async with httpx.AsyncClient(
                transport=proxy_transport, base_url="http://wguard"
            ) as client:
                ingest_resp = await client.post(
                    "/ingest/meta_leads",
                    json=META_LEAD_BASELINE,
                    headers={
                        "Authorization": "Bearer super-secret-token",
                        "X-Hub-Signature-256": "sha256=deadbeef",
                    },
                )
                assert ingest_resp.status_code == 200
                body = ingest_resp.json()
                assert body["status"] == "schema_locked"
                assert body["downstream_status_code"] == 200
                assert ingest_resp.headers["x-wguard-status"] == "schema_locked"

                # Confirm schema is locked in SQLite and reflected in status endpoint.
                locked_schema = await proxy_app.state.store.get_locked_schema("meta_leads")
                assert locked_schema is not None
                status_resp = await client.get("/sources/meta_leads/status")
                assert status_resp.status_code == 200
                status_data = status_resp.json()
                assert status_data["schema_locked"] is True
                assert status_data["total_payloads"] == 1
                assert status_data["drift_count"] == 0
                assert status_data["blocked_count"] == 0

            events_resp = await downstream_client.get("/events")
            assert events_resp.status_code == 200
            events = events_resp.json()
            assert len(events["webhooks"]) == 1
            assert len(events["alerts"]) == 0

            recorded = events["webhooks"][0]
            assert recorded["payload"] == META_LEAD_BASELINE
            assert "received_at" in recorded
            assert recorded["headers"]["x-wguard-source"] == "meta_leads"
            assert recorded["headers"]["x-wguard-status"] == "schema_locked"
            # Auth and signature secrets must be stripped from recorded headers.
            assert "authorization" not in recorded["headers"]
            assert "x-hub-signature-256" not in recorded["headers"]


async def test_e2e_drift_blocks_when_fail_closed_and_forwards_when_fail_open(
    tmp_path: Path,
) -> None:
    """Flow 2: Breaking drift blocks (422) when fail_open=False and forwards when fail_open=True."""
    mock_app = create_mock_downstream_app()
    cfg = _make_config(
        tmp_path / "e2e_flow2.db",
        sources=[
            SourceConfig(
                id="meta_strict",
                provider="meta",
                target_url=MOCK_WEBHOOK_URL,
                fail_open=False,
            ),
            SourceConfig(
                id="meta_open",
                provider="meta",
                target_url=MOCK_WEBHOOK_URL,
                fail_open=True,
            ),
        ],
    )
    expected_issues = {
        ("$.email", "missing_required"),
        ("$.budget", "type_mismatch"),
        ("$.phone", "unexpected_null"),
    }

    mock_transport = httpx.ASGITransport(app=mock_app)
    async with httpx.AsyncClient(
        transport=mock_transport, base_url=MOCK_BASE_URL
    ) as downstream_client:
        proxy_app = create_app(cfg, http_client=downstream_client, start_heartbeat=False)
        async with proxy_app.router.lifespan_context(proxy_app):
            proxy_transport = httpx.ASGITransport(app=proxy_app)
            async with httpx.AsyncClient(
                transport=proxy_transport, base_url="http://wguard"
            ) as client:
                # 1. Fail-closed source: lock baseline, then send drifted payload.
                lock_resp = await client.post("/ingest/meta_strict", json=META_LEAD_BASELINE)
                assert lock_resp.status_code == 200
                assert lock_resp.json()["status"] == "schema_locked"

                blocked_resp = await client.post("/ingest/meta_strict", json=META_LEAD_DRIFTED)
                assert blocked_resp.status_code == 422
                blocked_body = blocked_resp.json()
                assert blocked_body["status"] == "blocked"
                assert blocked_body["drift_report"]["has_breaking_drift"] is True

                events_after_block = (await downstream_client.get("/events")).json()
                assert len(events_after_block["webhooks"]) == 1
                assert len(events_after_block["alerts"]) == 1

                block_alert = events_after_block["alerts"][0]
                assert block_alert["alert_type"] == "schema_drift"
                assert block_alert["source_id"] == "meta_strict"
                assert block_alert["severity"] == "critical"
                assert block_alert["action_taken"] == "blocked"
                actual_block_issues = {
                    (issue["path"], issue["kind"])
                    for issue in block_alert["drift_report"]["issues"]
                }
                assert actual_block_issues == expected_issues

                # 2. Fail-open source: lock baseline, then drifted payload forwards AND alerts.
                open_lock = await client.post("/ingest/meta_open", json=META_LEAD_BASELINE)
                assert open_lock.status_code == 200

                open_drift = await client.post("/ingest/meta_open", json=META_LEAD_DRIFTED)
                assert open_drift.status_code == 200
                open_body = open_drift.json()
                assert open_body["status"] == "forwarded_with_drift"
                assert open_body["drift_report"]["has_breaking_drift"] is True

                events_after_open = (await downstream_client.get("/events")).json()
                # Total forwarded webhooks: strict baseline (1) + open baseline (1) + open drift (1)
                assert len(events_after_open["webhooks"]) == 3
                assert events_after_open["webhooks"][2]["payload"] == META_LEAD_DRIFTED
                assert (
                    events_after_open["webhooks"][2]["headers"]["x-wguard-status"]
                    == "forwarded_with_drift"
                )
                assert len(events_after_open["alerts"]) == 2

                open_alert = events_after_open["alerts"][1]
                assert open_alert["alert_type"] == "schema_drift"
                assert open_alert["source_id"] == "meta_open"
                assert open_alert["severity"] == "warning"
                assert open_alert["action_taken"] == "forwarded"
                actual_open_issues = {
                    (issue["path"], issue["kind"]) for issue in open_alert["drift_report"]["issues"]
                }
                assert actual_open_issues == expected_issues


async def test_e2e_silent_source_triggers_deduplicated_heartbeat_alert(tmp_path: Path) -> None:
    """Flow 3: Silent source emits heartbeat_silence alert and deduplicates on repeat check."""
    mock_app = create_mock_downstream_app()
    cfg = _make_config(
        tmp_path / "e2e_flow3.db",
        sources=[
            SourceConfig(
                id="meta_silent",
                provider="meta",
                target_url=MOCK_WEBHOOK_URL,
                max_silence_seconds=1,
            )
        ],
    )

    mock_transport = httpx.ASGITransport(app=mock_app)
    async with httpx.AsyncClient(
        transport=mock_transport, base_url=MOCK_BASE_URL
    ) as downstream_client:
        proxy_app = create_app(cfg, http_client=downstream_client, start_heartbeat=False)
        async with proxy_app.router.lifespan_context(proxy_app):
            # Advance past the 1s max_silence_seconds threshold.
            past_threshold = datetime.now(UTC) + timedelta(seconds=2)

            first_alerts = await proxy_app.state.heartbeat.check_once(now=past_threshold)
            assert len(first_alerts) == 1
            assert first_alerts[0].alert_type == "heartbeat_silence"
            assert first_alerts[0].source_id == "meta_silent"

            # Repeat check further in the future must deduplicate (no second alert).
            second_alerts = await proxy_app.state.heartbeat.check_once(
                now=past_threshold + timedelta(seconds=10)
            )
            assert second_alerts == []

            events = (await downstream_client.get("/events")).json()
            assert len(events["webhooks"]) == 0
            assert len(events["alerts"]) == 1

            alert = events["alerts"][0]
            assert alert["alert_type"] == "heartbeat_silence"
            assert alert["source_id"] == "meta_silent"
            assert alert["severity"] == "critical"
            assert alert["action_taken"] == "silence_detected"
            assert alert["max_silence_seconds"] == 1
            assert alert["silence_seconds"] >= 1.0


async def test_mock_downstream_health_and_reset() -> None:
    """Verify mock downstream /health and /reset endpoints isolate app instances."""
    app_a = create_mock_downstream_app()
    app_b = create_mock_downstream_app()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_a), base_url=MOCK_BASE_URL
    ) as client_a:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b), base_url=MOCK_BASE_URL
        ) as client_b:
            assert (await client_a.get("/health")).json() == {"status": "ok"}

            post_wh = await client_a.post("/agent/webhook", json={"lead": 1})
            assert post_wh.status_code == 200
            assert post_wh.json() == {"status": "received", "count": 1}

            post_alert = await client_a.post(
                "/alerts",
                json={
                    "alert_type": "schema_drift",
                    "source_id": "demo",
                    "severity": "critical",
                    "summary": "Demo drift",
                },
            )
            assert post_alert.status_code == 200
            assert post_alert.json() == {"status": "alert_logged", "count": 1}

            # Separate app instances maintain independent state lists.
            assert (await client_b.get("/events")).json() == {"webhooks": [], "alerts": []}

            reset_resp = await client_a.post("/reset")
            assert reset_resp.status_code == 200
            assert reset_resp.json() == {"status": "reset"}
            assert (await client_a.get("/events")).json() == {"webhooks": [], "alerts": []}
