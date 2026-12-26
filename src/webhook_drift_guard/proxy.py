"""FastAPI reverse proxy with HMAC verification, schema drift guard, and forwarding."""

import asyncio
import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator, Iterable, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from webhook_drift_guard import __version__
from webhook_drift_guard.config import HmacVerificationConfig, WGuardConfig
from webhook_drift_guard.heartbeat import HeartbeatMonitor, dispatch_alert
from webhook_drift_guard.models import AlertPayload, DriftReport, SourceHealthStatus
from webhook_drift_guard.schema import SchemaDepthExceededError, diff_payload, infer_schema
from webhook_drift_guard.security import SENSITIVE_HEADER_NAMES, redact_url, validate_outbound_url
from webhook_drift_guard.store import AsyncDriftStore

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_INTERNAL_HEADERS = frozenset({"x-wguard-source", "x-wguard-status", "x-wguard-eval-ms"})
_PREVIEW_MAX_CHARS = 512


class _InvalidContentLengthError(ValueError):
    """Raised when the incoming Content-Length header is malformed or negative."""


def verify_hmac_signature(
    body: bytes,
    header_value: str | None,
    hmac_cfg: HmacVerificationConfig,
) -> bool:
    """Verify webhook HMAC signatures in constant time.

    Supports standard `<prefix><hex>` headers (e.g. `sha256=<hex>`) and
    Stripe-style `t=<timestamp>,v1=<hex>` headers.
    """
    if not header_value:
        return False
    raw_header = header_value.strip()
    if not raw_header:
        return False

    secret_bytes = hmac_cfg.secret.get_secret_value().encode("utf-8")
    digestmod = hashlib.sha256 if hmac_cfg.algorithm == "sha256" else hashlib.sha1

    # Detect Stripe-style structured signature header: t=<ts>,v1=<sig>[,v1=<sig>...]
    if "t=" in raw_header and "v1=" in raw_header:
        timestamp: str | None = None
        v1_sigs: list[str] = []
        for part in raw_header.split(","):
            if "=" not in part:
                continue
            key, val = part.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key == "t" and timestamp is None:
                timestamp = val
            elif key == "v1" and val:
                v1_sigs.append(val.lower())
        if not timestamp or not v1_sigs:
            return False
        signed_payload = f"{timestamp}.".encode() + body
        expected = hmac.new(secret_bytes, signed_payload, digestmod).hexdigest().lower()
        matched = False
        for candidate in v1_sigs:
            if hmac.compare_digest(expected, candidate):
                matched = True
        return matched

    prefix = hmac_cfg.prefix
    if prefix:
        if not raw_header.startswith(prefix):
            return False
        provided = raw_header[len(prefix) :].strip().lower()
    else:
        provided = raw_header.lower()
    if not provided:
        return False

    expected = hmac.new(secret_bytes, body, digestmod).hexdigest().lower()
    return hmac.compare_digest(expected, provided)


def _build_outbound_headers(
    incoming_headers: Mapping[str, str],
    source_id: str,
    wguard_status: str,
    extra_strip_headers: Iterable[str] = (),
) -> dict[str, str]:
    connection_tokens: set[str] = set()
    if hasattr(incoming_headers, "getlist"):
        conn_values = incoming_headers.getlist("connection")
    else:
        raw_conn = incoming_headers.get("connection", "")
        conn_values = [raw_conn] if raw_conn else []
    for conn_value in conn_values:
        for token in conn_value.split(","):
            normalized = token.strip().lower()
            if normalized:
                connection_tokens.add(normalized)

    blocked = (
        _HOP_BY_HOP_HEADERS
        | _INTERNAL_HEADERS
        | SENSITIVE_HEADER_NAMES
        | connection_tokens
        | {name.lower() for name in extra_strip_headers}
    )
    headers: dict[str, str] = {}
    for key, value in incoming_headers.items():
        if key.lower() in blocked:
            continue
        headers[key] = value
    headers["X-WGuard-Source"] = source_id
    headers["X-WGuard-Status"] = wguard_status
    return headers


def _build_drift_alert(
    source_id: str,
    report: DriftReport,
    severity: Literal["critical", "warning", "info"],
    action_taken: Literal["forwarded", "blocked"],
) -> AlertPayload:
    preview_issues = ", ".join(f"{i.path} ({i.kind.value})" for i in report.issues[:3])
    if len(report.issues) > 3:
        preview_issues += f", +{len(report.issues) - 3} more"
    summary = (
        f"Schema drift detected on '{source_id}' ({len(report.issues)} issue(s), "
        f"action={action_taken}): {preview_issues}."
    )
    message = f"[{severity.upper()}] {summary}"
    return AlertPayload(
        alert_type="schema_drift",
        source_id=source_id,
        severity=severity,
        summary=summary,
        text=message,
        content=message,
        action_taken=action_taken,
        drift_report=report,
        timestamp=datetime.now(UTC),
    )


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes | None:
    content_lengths = request.headers.getlist("content-length")
    if content_lengths:
        if len(content_lengths) > 1:
            raise _InvalidContentLengthError("Multiple Content-Length headers are not allowed.")
        raw_cl = content_lengths[0].strip()
        if not raw_cl or not raw_cl.isascii() or not raw_cl.isdigit():
            raise _InvalidContentLengthError("Invalid Content-Length header.")
        try:
            declared = int(raw_cl)
        except ValueError as exc:
            raise _InvalidContentLengthError("Invalid Content-Length header.") from exc
        if declared > max_bytes:
            return None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _response_headers(status_label: str, eval_ms: float) -> dict[str, str]:
    return {
        "X-WGuard-Status": status_label,
        "X-WGuard-Eval-Ms": f"{eval_ms:.3f}",
    }


def create_app(
    config: WGuardConfig,
    store: AsyncDriftStore | None = None,
    http_client: httpx.AsyncClient | None = None,
    start_heartbeat: bool = True,
) -> FastAPI:
    """Create and configure the webhook-drift-guard FastAPI application."""
    owns_store = store is None
    owns_client = http_client is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        active_store = store if store is not None else AsyncDriftStore(config.database_path)
        if owns_store:
            await active_store.init_db()
        await active_store.sync_sources(config.sources)

        schema_cache: dict[str, dict[str, Any]] = {}
        for source in config.sources:
            locked = await active_store.get_locked_schema(source.id)
            if locked is not None:
                schema_cache[source.id] = locked

        active_client = (
            http_client
            if http_client is not None
            else httpx.AsyncClient(
                follow_redirects=False,
                timeout=config.forward_timeout_seconds,
            )
        )
        heartbeat = HeartbeatMonitor(
            config=config,
            store=active_store,
            http_client=active_client,
        )

        app.state.config = config
        app.state.store = active_store
        app.state.heartbeat = heartbeat
        app.state.schema_cache = schema_cache

        if start_heartbeat:
            await heartbeat.start()
        try:
            yield
        finally:
            if start_heartbeat:
                await heartbeat.stop()
            if owns_client:
                await active_client.aclose()
            if owns_store:
                await active_store.close()

    app = FastAPI(
        title="webhook-drift-guard",
        version=__version__,
        lifespan=lifespan,
    )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "sources_configured": len(config.sources),
        }

    @app.get("/sources/{source_id}/status", response_model=SourceHealthStatus)
    async def source_status(source_id: str, request: Request) -> SourceHealthStatus:
        active_store: AsyncDriftStore = request.app.state.store
        heartbeat: HeartbeatMonitor = request.app.state.heartbeat
        status = await active_store.get_source_status(
            source_id,
            reference_start=heartbeat.started_at,
        )
        if status is None:
            raise HTTPException(status_code=404, detail=f"Unknown source '{source_id}'.")
        return status

    @app.post("/ingest/{source_id}")
    async def ingest(source_id: str, request: Request) -> JSONResponse:
        source = config.get_source(source_id)
        if source is None:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown source '{source_id}'."},
            )

        try:
            raw_body = await _read_bounded_body(request, config.max_payload_bytes)
        except _InvalidContentLengthError as exc:
            return JSONResponse(
                status_code=400,
                content={"detail": str(exc)},
            )
        if raw_body is None:
            return JSONResponse(
                status_code=413,
                content={
                    "detail": (
                        f"Payload exceeds maximum allowed size of {config.max_payload_bytes} bytes."
                    )
                },
            )

        if source.hmac is not None:
            sig_header = request.headers.get(source.hmac.header)
            if not verify_hmac_signature(raw_body, sig_header, source.hmac):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or missing HMAC signature."},
                )

        try:
            decoded = raw_body.decode("utf-8")
            parsed = json.loads(decoded)
        except RecursionError:
            return JSONResponse(
                status_code=422,
                content={
                    "status": "rejected",
                    "source_id": source_id,
                    "detail": "JSON payload exceeds maximum parser recursion depth.",
                },
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return JSONResponse(
                status_code=400,
                content={"detail": f"Invalid JSON payload: {exc}"},
            )

        if not isinstance(parsed, dict):
            return JSONResponse(
                status_code=400,
                content={"detail": "Payload must be a top-level JSON object."},
            )

        payload_hash = hashlib.sha256(raw_body).hexdigest()
        payload_preview = decoded[:_PREVIEW_MAX_CHARS]

        active_store: AsyncDriftStore = request.app.state.store
        heartbeat: HeartbeatMonitor = request.app.state.heartbeat
        schema_cache: dict[str, dict[str, Any]] = request.app.state.schema_cache
        active_client: httpx.AsyncClient = heartbeat.http_client

        extra_strip = (source.hmac.header,) if source.hmac is not None else ()

        async def _forward(status_label: str) -> tuple[httpx.Response | None, str | None]:
            try:
                await asyncio.to_thread(
                    validate_outbound_url,
                    source.target_url,
                    allow_private_targets=config.allow_private_targets,
                    resolve_dns=not config.allow_private_targets,
                )
            except ValueError as exc:
                return None, f"Blocked unsafe target URL: {exc}"
            outbound_headers = _build_outbound_headers(
                request.headers,
                source_id=source_id,
                wguard_status=status_label,
                extra_strip_headers=extra_strip,
            )
            try:
                resp = await active_client.post(
                    source.target_url,
                    content=raw_body,
                    headers=outbound_headers,
                    timeout=config.forward_timeout_seconds,
                    follow_redirects=False,
                )
                return resp, None
            except httpx.HTTPError as exc:
                return (
                    None,
                    f"{type(exc).__name__} contacting {redact_url(source.target_url)}",
                )

        locked_schema = schema_cache.get(source_id)
        if locked_schema is None:
            locked_schema = await active_store.get_locked_schema(source_id)
            if locked_schema is not None:
                schema_cache[source_id] = locked_schema

        if locked_schema is None:
            eval_start = time.perf_counter()
            try:
                inferred = infer_schema(parsed)
            except SchemaDepthExceededError as exc:
                return JSONResponse(
                    status_code=422,
                    content={
                        "status": "rejected",
                        "source_id": source_id,
                        "detail": str(exc),
                    },
                )
            eval_ms = (time.perf_counter() - eval_start) * 1000.0

            won_race = await active_store.lock_schema_if_unset(source_id, inferred)
            if won_race:
                schema_cache[source_id] = inferred
                resp, err = await _forward("schema_locked")
                if err is not None or resp is None:
                    await active_store.record_ingest(
                        source_id=source_id,
                        payload_hash=payload_hash,
                        payload_preview=payload_preview,
                        forwarded=False,
                        drift_report=None,
                        action_taken="forward_failed",
                    )
                    return JSONResponse(
                        status_code=502,
                        content={
                            "status": "forward_error",
                            "source_id": source_id,
                            "detail": f"Failed to forward payload to target: {err}",
                            "drift_report": None,
                        },
                        headers=_response_headers("schema_locked", eval_ms),
                    )
                await active_store.record_ingest(
                    source_id=source_id,
                    payload_hash=payload_hash,
                    payload_preview=payload_preview,
                    forwarded=True,
                    drift_report=None,
                    action_taken="forwarded",
                )
                return JSONResponse(
                    status_code=200,
                    content={
                        "status": "schema_locked",
                        "source_id": source_id,
                        "downstream_status_code": resp.status_code,
                        "drift_report": None,
                    },
                    headers=_response_headers("schema_locked", eval_ms),
                )

            # Lost race: validate against winning schema persisted by concurrent request.
            winning_schema = await active_store.get_locked_schema(source_id)
            if winning_schema is None:
                return JSONResponse(
                    status_code=500,
                    content={"detail": f"Failed to retrieve locked schema for '{source_id}'."},
                )
            schema_cache[source_id] = winning_schema
            locked_schema = winning_schema

        try:
            report = diff_payload(locked_schema, parsed, source_id=source_id)
        except SchemaDepthExceededError as exc:
            return JSONResponse(
                status_code=422,
                content={
                    "status": "rejected",
                    "source_id": source_id,
                    "detail": str(exc),
                },
            )

        report_json = report.model_dump(mode="json")

        if report.has_breaking_drift and not source.fail_open:
            alert = _build_drift_alert(
                source_id=source_id,
                report=report,
                severity="critical",
                action_taken="blocked",
            )
            await active_store.record_ingest(
                source_id=source_id,
                payload_hash=payload_hash,
                payload_preview=payload_preview,
                forwarded=False,
                drift_report=report,
                action_taken="blocked",
            )
            await dispatch_alert(
                active_client,
                config.get_alert_urls(source_id),
                alert,
                allow_private_targets=config.allow_private_targets,
            )
            return JSONResponse(
                status_code=422,
                content={
                    "status": "blocked",
                    "source_id": source_id,
                    "drift_report": report_json,
                },
                headers=_response_headers("blocked", report.evaluated_ms),
            )

        if report.has_breaking_drift and source.fail_open:
            status_label = "forwarded_with_drift"
            alert_to_send: AlertPayload | None = _build_drift_alert(
                source_id=source_id,
                report=report,
                severity="warning",
                action_taken="forwarded",
            )
        elif report.has_any_drift:
            status_label = "forwarded_non_breaking_drift"
            alert_to_send = (
                _build_drift_alert(
                    source_id=source_id,
                    report=report,
                    severity="info",
                    action_taken="forwarded",
                )
                if source.alert_on_non_breaking
                else None
            )
        else:
            status_label = "forwarded"
            alert_to_send = None

        resp, err = await _forward(status_label)
        if err is not None or resp is None:
            await active_store.record_ingest(
                source_id=source_id,
                payload_hash=payload_hash,
                payload_preview=payload_preview,
                forwarded=False,
                drift_report=report,
                action_taken="forward_failed",
            )
            if alert_to_send is not None:
                await dispatch_alert(
                    active_client,
                    config.get_alert_urls(source_id),
                    alert_to_send,
                    allow_private_targets=config.allow_private_targets,
                )
            return JSONResponse(
                status_code=502,
                content={
                    "status": "forward_error",
                    "source_id": source_id,
                    "detail": f"Failed to forward payload to target: {err}",
                    "drift_report": report_json,
                },
                headers=_response_headers(status_label, report.evaluated_ms),
            )

        await active_store.record_ingest(
            source_id=source_id,
            payload_hash=payload_hash,
            payload_preview=payload_preview,
            forwarded=True,
            drift_report=report,
            action_taken="forwarded",
        )
        if alert_to_send is not None:
            await dispatch_alert(
                active_client,
                config.get_alert_urls(source_id),
                alert_to_send,
                allow_private_targets=config.allow_private_targets,
            )

        return JSONResponse(
            status_code=200,
            content={
                "status": status_label,
                "source_id": source_id,
                "downstream_status_code": resp.status_code,
                "drift_report": report_json,
            },
            headers=_response_headers(status_label, report.evaluated_ms),
        )

    return app
