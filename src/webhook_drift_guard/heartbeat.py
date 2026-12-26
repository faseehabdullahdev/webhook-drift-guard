"""Background dead-pipeline heartbeat monitor and resilient alert dispatcher."""

import asyncio
import logging
from contextlib import suppress
from datetime import UTC, datetime

import httpx

from webhook_drift_guard.config import WGuardConfig
from webhook_drift_guard.models import AlertPayload
from webhook_drift_guard.security import redact_url, validate_outbound_url
from webhook_drift_guard.store import AsyncDriftStore

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


async def dispatch_alert(
    http_client: httpx.AsyncClient,
    urls: list[str],
    alert: AlertPayload,
    timeout: float = 5.0,
    allow_private_targets: bool = True,
) -> list[str]:
    """POST alert JSON to each configured webhook URL, swallowing endpoint errors."""
    if not urls:
        return []
    body = alert.model_dump(mode="json")
    delivered: list[str] = []
    for url in urls:
        safe_label = redact_url(url)
        try:
            await asyncio.to_thread(
                validate_outbound_url,
                url,
                allow_private_targets=allow_private_targets,
                resolve_dns=not allow_private_targets,
            )
        except ValueError as exc:
            logger.warning(
                "Blocked unsafe alert webhook %s for source=%s alert_type=%s: %s",
                safe_label,
                alert.source_id,
                alert.alert_type,
                exc,
            )
            continue
        try:
            response = await http_client.post(
                url,
                json=body,
                timeout=timeout,
                follow_redirects=False,
            )
            if 200 <= response.status_code < 300:
                delivered.append(url)
            else:
                logger.warning(
                    "Alert webhook %s returned HTTP %s for source=%s alert_type=%s",
                    safe_label,
                    response.status_code,
                    alert.source_id,
                    alert.alert_type,
                )
        except Exception as exc:
            logger.warning(
                "Alert webhook %s failed for source=%s alert_type=%s: %s",
                safe_label,
                alert.source_id,
                alert.alert_type,
                type(exc).__name__,
            )
    return delivered


class HeartbeatMonitor:
    """Periodically checks webhook sources for silence past max_silence_seconds."""

    def __init__(
        self,
        config: WGuardConfig,
        store: AsyncDriftStore,
        http_client: httpx.AsyncClient,
        started_at: datetime | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.http_client = http_client
        self.started_at = _ensure_utc(started_at) if started_at is not None else datetime.now(UTC)
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    async def check_once(self, now: datetime | None = None) -> list[AlertPayload]:
        """Evaluate all sources once and dispatch deduplicated silence alerts."""
        check_time = _ensure_utc(now) if now is not None else datetime.now(UTC)
        statuses = await self.store.list_source_statuses(
            now=check_time,
            reference_start=self.started_at,
        )
        dispatched_alerts: list[AlertPayload] = []

        for status in statuses:
            if not status.is_silent:
                continue
            already_alerted = await self.store.get_silence_alerted_at(status.source_id)
            if already_alerted is not None:
                continue

            elapsed = status.seconds_since_last_seen or 0.0
            if status.last_seen_at is not None:
                seen_desc = f"last seen {elapsed:.1f}s ago"
            else:
                seen_desc = f"never seen ({elapsed:.1f}s since monitor start)"
            summary = (
                f"Webhook source '{status.source_id}' is silent "
                f"({seen_desc}; max {status.max_silence_seconds}s)."
            )
            message = f"[CRITICAL] {summary}"

            alert = AlertPayload(
                alert_type="heartbeat_silence",
                source_id=status.source_id,
                severity="critical",
                summary=summary,
                text=message,
                content=message,
                action_taken="silence_detected",
                silence_seconds=status.seconds_since_last_seen,
                max_silence_seconds=status.max_silence_seconds,
                timestamp=check_time,
            )
            await self.store.mark_silence_alerted(status.source_id, check_time)
            await dispatch_alert(
                self.http_client,
                self.config.get_alert_urls(status.source_id),
                alert,
                allow_private_targets=self.config.allow_private_targets,
            )
            dispatched_alerts.append(alert)

        return dispatched_alerts

    async def _run_loop(self) -> None:
        interval = self.config.heartbeat_check_interval_seconds
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                break
            except TimeoutError:
                pass
            try:
                await self.check_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Unhandled error during heartbeat monitor check.")

    async def start(self) -> None:
        """Start the background heartbeat check task."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        """Stop the background heartbeat check task cleanly."""
        self._stop_event.set()
        task = self._task
        self._task = None
        if task is None:
            return
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
