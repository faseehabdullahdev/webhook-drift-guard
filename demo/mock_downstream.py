"""Standalone FastAPI downstream AI agent mock and alert sink for drift demos."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request

logger = logging.getLogger("webhook_drift_guard.demo")

_SENSITIVE_HEADER_SUBSTRINGS = (
    "authorization",
    "signature",
    "secret",
    "token",
    "cookie",
    "api-key",
    "apikey",
    "hmac",
    "credential",
    "password",
)


def _filter_headers(headers: Any) -> dict[str, str]:
    """Return a copy of headers excluding authentication and signature secrets."""
    safe: dict[str, str] = {}
    for key, value in headers.items():
        lower_key = key.lower()
        if any(marker in lower_key for marker in _SENSITIVE_HEADER_SUBSTRINGS):
            continue
        safe[lower_key] = value
    return safe


def create_mock_downstream_app() -> FastAPI:
    """Create a fresh standalone mock downstream AI agent and alert sink app."""
    mock_app = FastAPI(title="webhook-drift-guard-mock-downstream")
    mock_app.state.webhooks = []
    mock_app.state.alerts = []

    @mock_app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @mock_app.post("/agent/webhook")
    async def receive_webhook(request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
        except (UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        webhooks: list[dict[str, Any]] = request.app.state.webhooks
        entry: dict[str, Any] = {
            "received_at": datetime.now(UTC).isoformat(),
            "headers": _filter_headers(request.headers),
            "payload": payload,
        }
        webhooks.append(entry)
        count = len(webhooks)
        logger.info(
            "Received downstream webhook #%d (source=%s status=%s)",
            count,
            entry["headers"].get("x-wguard-source", "unknown"),
            entry["headers"].get("x-wguard-status", "unknown"),
        )
        return {"status": "received", "count": count}

    @mock_app.post("/alerts")
    async def receive_alert(request: Request) -> dict[str, Any]:
        try:
            alert = await request.json()
        except (UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON alert: {exc}") from exc

        if not isinstance(alert, dict):
            raise HTTPException(status_code=400, detail="Alert payload must be a JSON object.")

        alerts: list[dict[str, Any]] = request.app.state.alerts
        alerts.append(alert)
        count = len(alerts)
        logger.warning(
            "Alert #%d [%s] type=%s source=%s action=%s: %s",
            count,
            str(alert.get("severity", "unknown")).upper(),
            alert.get("alert_type", "unknown"),
            alert.get("source_id", "unknown"),
            alert.get("action_taken", "unknown"),
            alert.get("summary", ""),
        )
        return {"status": "alert_logged", "count": count}

    @mock_app.get("/events")
    async def get_events(request: Request) -> dict[str, list[dict[str, Any]]]:
        return {
            "webhooks": list(request.app.state.webhooks),
            "alerts": list(request.app.state.alerts),
        }

    @mock_app.post("/reset")
    async def reset_events(request: Request) -> dict[str, str]:
        request.app.state.webhooks.clear()
        request.app.state.alerts.clear()
        logger.info("Cleared recorded webhooks and alerts.")
        return {"status": "reset"}

    return mock_app


app = create_mock_downstream_app()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000)
