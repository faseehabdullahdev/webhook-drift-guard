"""Integration tests for the webhook-drift-guard FastAPI reverse proxy."""

import hashlib
import hmac
import json
from pathlib import Path

import httpx
from pydantic import SecretStr

from webhook_drift_guard import __version__
from webhook_drift_guard.config import HmacVerificationConfig, SourceConfig, WGuardConfig
from webhook_drift_guard.proxy import create_app


def _make_config(
    db_path: Path,
    *,
    sources: list[SourceConfig],
    global_alerts: list[str] | None = None,
    max_payload_bytes: int = 1_048_576,
) -> WGuardConfig:
    return WGuardConfig(
        database_path=str(db_path),
        max_payload_bytes=max_payload_bytes,
        global_alert_webhook_urls=global_alerts or ["http://alerts.local/webhook"],
        sources=sources,
    )


def _sign_sha256(secret: str, body: bytes, prefix: str = "sha256=") -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def _sign_stripe(secret: str, body: bytes, timestamp: str = "1700000000") -> str:
    signed = f"{timestamp}.".encode() + body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


async def test_health_status_and_404_unknown_source(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path / "proxy.db",
        sources=[
            SourceConfig(
                id="meta_leads",
                provider="meta",
                target_url="http://downstream.local/meta",
            )
        ],
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                health = await client.get("/health")
                assert health.status_code == 200
                assert health.json() == {
                    "status": "ok",
                    "version": __version__,
                    "sources_configured": 1,
                }

                status = await client.get("/sources/meta_leads/status")
                assert status.status_code == 200
                data = status.json()
                assert data["source_id"] == "meta_leads"
                assert data["schema_locked"] is False
                assert data["total_payloads"] == 0

                missing_status = await client.get("/sources/nope/status")
                assert missing_status.status_code == 404

                missing_ingest = await client.post("/ingest/nope", json={"a": 1})
                assert missing_ingest.status_code == 404


async def test_413_oversized_and_400_invalid_json(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path / "validation.db",
        max_payload_bytes=1024,
        sources=[SourceConfig(id="s1", target_url="http://downstream.local/s1")],
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                oversized = b'{"data":"' + (b"x" * 1100) + b'"}'
                resp_413 = await client.post(
                    "/ingest/s1",
                    content=oversized,
                    headers={"content-type": "application/json"},
                )
                assert resp_413.status_code == 413

                resp_bad_json = await client.post(
                    "/ingest/s1",
                    content=b"{not json",
                    headers={"content-type": "application/json"},
                )
                assert resp_bad_json.status_code == 400

                resp_array = await client.post("/ingest/s1", json=[1, 2, 3])
                assert resp_array.status_code == 400


async def test_hmac_verification_standard_and_stripe(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path / "hmac.db",
        sources=[
            SourceConfig(
                id="meta_sig",
                provider="meta",
                target_url="http://downstream.local/meta",
                hmac=HmacVerificationConfig(
                    header="X-Hub-Signature-256",
                    secret=SecretStr("meta-secret"),
                    algorithm="sha256",
                    prefix="sha256=",
                ),
            ),
            SourceConfig(
                id="stripe_sig",
                provider="stripe",
                target_url="http://downstream.local/stripe",
                hmac=HmacVerificationConfig(
                    header="Stripe-Signature",
                    secret=SecretStr("whsec_test"),
                    algorithm="sha256",
                    prefix="",
                ),
            ),
        ],
    )
    forwarded_headers: list[httpx.Headers] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if "downstream.local" in str(request.url):
            forwarded_headers.append(request.headers)
        return httpx.Response(200, json={"ok": True})

    raw = json.dumps({"email": "lead@example.com"}).encode("utf-8")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Standard X-Hub-Signature-256: missing / invalid -> 401
                assert (
                    await client.post(
                        "/ingest/meta_sig",
                        content=raw,
                        headers={"content-type": "application/json"},
                    )
                ).status_code == 401
                assert (
                    await client.post(
                        "/ingest/meta_sig",
                        content=raw,
                        headers={
                            "content-type": "application/json",
                            "X-Hub-Signature-256": "sha256=deadbeef",
                        },
                    )
                ).status_code == 401
                ok_meta = await client.post(
                    "/ingest/meta_sig",
                    content=raw,
                    headers={
                        "content-type": "application/json",
                        "X-Hub-Signature-256": _sign_sha256("meta-secret", raw),
                    },
                )
                assert ok_meta.status_code == 200
                assert ok_meta.headers["x-wguard-status"] == "schema_locked"

                # Stripe t=...,v1=...: invalid -> 401, valid -> 200
                assert (
                    await client.post(
                        "/ingest/stripe_sig",
                        content=raw,
                        headers={
                            "content-type": "application/json",
                            "Stripe-Signature": "t=1700000000,v1=badhex",
                        },
                    )
                ).status_code == 401
                ok_stripe = await client.post(
                    "/ingest/stripe_sig",
                    content=raw,
                    headers={
                        "content-type": "application/json",
                        "Stripe-Signature": _sign_stripe("whsec_test", raw),
                    },
                )
                assert ok_stripe.status_code == 200
                assert ok_stripe.headers["x-wguard-status"] == "schema_locked"
                # Hop-by-hop host header must not be forwarded from proxy request.
                assert forwarded_headers[0].get("host") == "downstream.local"


async def test_lock_block_fail_open_non_breaking_and_latency(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path / "drift.db",
        sources=[
            SourceConfig(
                id="strict_src",
                target_url="http://downstream.local/strict",
                fail_open=False,
            ),
            SourceConfig(
                id="open_src",
                target_url="http://downstream.local/open",
                fail_open=True,
            ),
        ],
    )
    forwarded: list[tuple[str, dict[str, object]]] = []
    alerts: list[dict[str, object]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if "alerts.local" in str(request.url):
            alerts.append(body)
        else:
            forwarded.append((str(request.url), body))
        return httpx.Response(200, json={"accepted": True})

    baseline = {"email": "a@example.com", "score": 10}
    breaking = {"score": "high"}
    non_breaking = {"email": "b@example.com", "score": 20, "utm_source": "meta"}

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # 1. Strict source locks schema and forwards baseline.
                lock_resp = await client.post("/ingest/strict_src", json=baseline)
                assert lock_resp.status_code == 200
                assert lock_resp.json()["status"] == "schema_locked"
                assert lock_resp.headers["x-wguard-status"] == "schema_locked"
                assert float(lock_resp.headers["x-wguard-eval-ms"]) < 5.0

                # 2. Clean match forwards cleanly under 5ms.
                clean_resp = await client.post("/ingest/strict_src", json=baseline)
                assert clean_resp.status_code == 200
                assert clean_resp.json()["status"] == "forwarded"
                assert float(clean_resp.headers["x-wguard-eval-ms"]) < 5.0

                # 3. Non-breaking added field forwards without alerting.
                nb_resp = await client.post("/ingest/strict_src", json=non_breaking)
                assert nb_resp.status_code == 200
                assert nb_resp.json()["status"] == "forwarded_non_breaking_drift"
                assert float(nb_resp.headers["x-wguard-eval-ms"]) < 5.0
                assert alerts == []

                # 4. Breaking drift on fail_open=False blocks with 422 and dispatches alert.
                blocked_resp = await client.post("/ingest/strict_src", json=breaking)
                assert blocked_resp.status_code == 422
                blocked_body = blocked_resp.json()
                assert blocked_body["status"] == "blocked"
                assert blocked_body["drift_report"]["has_breaking_drift"] is True
                assert float(blocked_resp.headers["x-wguard-eval-ms"]) < 5.0
                assert len(alerts) == 1
                assert alerts[0]["action_taken"] == "blocked"
                assert alerts[0]["severity"] == "critical"
                assert len(forwarded) == 3

                # 5. Breaking drift on fail_open=True forwards and dispatches warning alert.
                assert (await client.post("/ingest/open_src", json=baseline)).status_code == 200
                open_resp = await client.post("/ingest/open_src", json=breaking)
                assert open_resp.status_code == 200
                open_body = open_resp.json()
                assert open_body["status"] == "forwarded_with_drift"
                assert open_body["drift_report"]["has_breaking_drift"] is True
                assert len(alerts) == 2
                assert alerts[1]["action_taken"] == "forwarded"
                assert alerts[1]["severity"] == "warning"
                assert len(forwarded) == 5

                strict_status = (await client.get("/sources/strict_src/status")).json()
                assert strict_status["schema_locked"] is True
                assert strict_status["total_payloads"] == 4
                assert strict_status["drift_count"] == 2
                assert strict_status["blocked_count"] == 1


async def test_non_breaking_alert_flag_depth_limit_and_502(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path / "edge.db",
        sources=[
            SourceConfig(
                id="nb_alert",
                target_url="http://downstream.local/nb",
                alert_on_non_breaking=True,
            ),
            SourceConfig(
                id="down_src",
                target_url="http://down.local/hook",
            ),
        ],
    )
    alerts: list[dict[str, object]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if "alerts.local" in str(request.url):
            alerts.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        if "down.local" in str(request.url):
            raise httpx.ConnectError("downstream unreachable", request=request)
        return httpx.Response(200, json={"ok": True})

    deep: dict[str, object] = {"leaf": 1}
    for _ in range(34):
        deep = {"next": deep}

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Non-breaking drift triggers info alert when alert_on_non_breaking=True.
                assert (await client.post("/ingest/nb_alert", json={"id": 1})).status_code == 200
                nb = await client.post("/ingest/nb_alert", json={"id": 2, "extra": "new"})
                assert nb.status_code == 200
                assert nb.json()["status"] == "forwarded_non_breaking_drift"
                assert len(alerts) == 1
                assert alerts[0]["severity"] == "info"

                # Excessive nesting depth rejected with 422.
                depth_resp = await client.post("/ingest/nb_alert", json=deep)
                assert depth_resp.status_code == 422
                assert depth_resp.json()["status"] == "rejected"

                # Downstream HTTP failure returns clean 502 and records ingest attempt.
                bad_gw = await client.post("/ingest/down_src", json={"id": 1})
                assert bad_gw.status_code == 502
                assert bad_gw.json()["status"] == "forward_error"
                down_status = (await client.get("/sources/down_src/status")).json()
                assert down_status["total_payloads"] == 1
