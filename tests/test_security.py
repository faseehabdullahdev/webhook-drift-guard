"""Security & edge-case regression tests covering all 5 audit vectors."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import hmac
import json
import logging
import socket
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from demo.mock_downstream import create_mock_downstream_app
from pydantic import SecretStr

from webhook_drift_guard.config import (
    ConfigValidationError,
    HmacVerificationConfig,
    SourceConfig,
    WGuardConfig,
    load_config,
)
from webhook_drift_guard.heartbeat import dispatch_alert
from webhook_drift_guard.models import AlertPayload
from webhook_drift_guard.proxy import create_app
from webhook_drift_guard.schema import (
    MAX_SCHEMA_DEPTH,
    SchemaDepthExceededError,
    diff_payload,
    infer_schema,
)
from webhook_drift_guard.security import redact_url, validate_outbound_url
from webhook_drift_guard.store import (
    AsyncDriftStore,
    read_drift_events_sync,
    read_source_statuses_sync,
)


async def _asgi_post_raw(
    app: Any,
    path: str,
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
) -> tuple[int, dict[str, Any], int]:
    """Invoke an ASGI app directly with raw headers and streaming body chunks."""
    sent_chunks = 0
    response_status = 0
    response_body = bytearray()

    async def receive() -> dict[str, Any]:
        nonlocal sent_chunks
        if sent_chunks < len(chunks):
            chunk = chunks[sent_chunks]
            sent_chunks += 1
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": sent_chunks < len(chunks),
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status
        if message["type"] == "http.response.start":
            response_status = int(message["status"])
        elif message["type"] == "http.response.body":
            response_body.extend(message.get("body", b""))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    payload = json.loads(response_body.decode("utf-8")) if response_body else {}
    return response_status, payload, sent_chunks


def _sign_sha256(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Vector 1: Oversized payload DoS & Content-Length validation
# ---------------------------------------------------------------------------


async def test_oversized_payload_header_chunked_and_spoofed(tmp_path: Path) -> None:
    cfg = WGuardConfig(
        database_path=str(tmp_path / "dos.db"),
        max_payload_bytes=1024,
        sources=[SourceConfig(id="s1", target_url="http://downstream.local/hook")],
    )

    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as upstream:
        app = create_app(cfg, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            # 1. Oversized Content-Length aborts immediately before reading chunks.
            status, body, consumed = await _asgi_post_raw(
                app,
                "/ingest/s1",
                headers=[
                    (b"content-type", b"application/json"),
                    (b"content-length", b"5000"),
                ],
                chunks=[b"a" * 500, b"b" * 500],
            )
            assert status == 413
            assert consumed == 0
            assert "1024" in body["detail"]

            # 2. Chunked stream (no Content-Length) aborts as soon as total > max_payload_bytes.
            chunks = [b"x" * 400 for _ in range(10)]
            status, _, consumed = await _asgi_post_raw(
                app,
                "/ingest/s1",
                headers=[
                    (b"content-type", b"application/json"),
                    (b"transfer-encoding", b"chunked"),
                ],
                chunks=chunks,
            )
            assert status == 413
            assert consumed == 3  # 400 + 400 + 400 = 1200 > 1024; remaining 7 chunks unread.

            # 3. Spoofed smaller Content-Length with larger actual body still returns 413.
            status, _, consumed = await _asgi_post_raw(
                app,
                "/ingest/s1",
                headers=[
                    (b"content-type", b"application/json"),
                    (b"content-length", b"10"),
                ],
                chunks=[b"{" + b"a" * 600, b"b" * 600 + b"}"],
            )
            assert status == 413
            assert consumed == 2


@pytest.mark.parametrize(
    "raw_headers",
    [
        [(b"content-length", b"-5")],
        [(b"content-length", b"not-a-number")],
        [(b"content-length", b"10, 20")],
        [(b"content-length", b"")],
        [(b"content-length", "\u00b2".encode("latin-1"))],  # Unicode superscript 2
        [(b"content-length", b"9" * 5000)],
        [(b"content-length", b"10"), (b"content-length", b"20")],
    ],
)
async def test_invalid_content_length_returns_400_never_500(
    tmp_path: Path,
    raw_headers: list[tuple[bytes, bytes]],
) -> None:
    cfg = WGuardConfig(
        database_path=str(tmp_path / "cl.db"),
        max_payload_bytes=1024,
        sources=[SourceConfig(id="s1", target_url="http://downstream.local/hook")],
    )

    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as upstream:
        app = create_app(cfg, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            status, body, _ = await _asgi_post_raw(
                app,
                "/ingest/s1",
                headers=[(b"content-type", b"application/json"), *raw_headers],
                chunks=[b'{"ok":true}'],
            )
            assert status == 400
            assert "Content-Length" in body["detail"]


# ---------------------------------------------------------------------------
# Vector 2: Deeply nested JSON recursion limits (objects & arrays)
# ---------------------------------------------------------------------------


def test_schema_depth_limit_enforced_for_nested_arrays_and_dicts() -> None:
    nested_arr: Any = 1
    for _ in range(MAX_SCHEMA_DEPTH + 1):
        nested_arr = [nested_arr]
    arr_payload = {"arr": nested_arr}

    with pytest.raises(SchemaDepthExceededError):
        infer_schema(arr_payload)

    empty_arr_schema = infer_schema({"arr": []})
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(empty_arr_schema, arr_payload)

    typed_arr_schema = infer_schema({"arr": [1]})
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(typed_arr_schema, arr_payload)

    mismatch_schema = infer_schema({"arr": "text"})
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(mismatch_schema, arr_payload)

    added_field_schema = infer_schema({"other": 1})
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(added_field_schema, arr_payload)

    deep_obj: dict[str, Any] = {"leaf": 1}
    for _ in range(MAX_SCHEMA_DEPTH + 1):
        deep_obj = {"n": deep_obj}
    with pytest.raises(SchemaDepthExceededError):
        infer_schema(deep_obj)
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(infer_schema({"n": {}}), deep_obj)


async def test_proxy_rejects_deep_objects_arrays_and_recursion_error_with_422(
    tmp_path: Path,
) -> None:
    cfg = WGuardConfig(
        database_path=str(tmp_path / "depth.db"),
        max_payload_bytes=1_048_576,
        sources=[SourceConfig(id="s1", target_url="http://downstream.local/hook")],
    )

    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    deep_arr_raw = b'{"arr":' + (b"[" * 40) + b"1" + (b"]" * 40) + b"}"
    deep_obj_raw = (b'{"a":' * 40) + b"1" + (b"}" * 40)
    extreme_obj_raw = (b'{"a":' * 2000) + b"1" + (b"}" * 2000)
    extreme_arr_raw = b'{"a":' + (b"[" * 2000) + b"1" + (b"]" * 2000) + b"}"

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as upstream:
        app = create_app(cfg, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                for raw in (deep_arr_raw, deep_obj_raw, extreme_obj_raw, extreme_arr_raw):
                    resp = await client.post(
                        "/ingest/s1",
                        content=raw,
                        headers={"content-type": "application/json"},
                    )
                    assert resp.status_code == 422
                    assert resp.json()["status"] == "rejected"

                # None of the rejected payloads should have locked the schema.
                status = (await client.get("/sources/s1/status")).json()
                assert status["schema_locked"] is False


# ---------------------------------------------------------------------------
# Vector 3: SSRF protection & redirect blocking
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "javascript:alert(1)",
        "http://",
        "http://example.com:99999/hook",
        "http://user:TOP_SECRET_PASS@example.com/hook",
        "http://user@example.com/hook",
        "http://@example.com/hook",
        "http://evil.com\\@169.254.169.254/hook",
        "http://example.com/hook\r\nInjected: yes",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://metadata.goog/computeMetadata/v1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
    ],
)
def test_ssrf_unconditionally_blocked_even_with_allow_private_true(bad_url: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        validate_outbound_url(bad_url, allow_private_targets=True, resolve_dns=False)
    assert "TOP_SECRET_PASS" not in str(exc_info.value)


@pytest.mark.parametrize(
    "private_url",
    [
        "http://127.0.0.1:9000/hook",
        "http://localhost:9000/hook",
        "http://api.localhost/hook",
        "http://[::1]:9000/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://10.0.0.5/hook",
        "http://172.16.0.10/hook",
        "http://192.168.1.25/hook",
        "http://169.254.1.1/hook",
        "http://224.0.0.1/hook",
        "http://240.0.0.1/hook",
        "http://0.0.0.0/hook",
        "http://0x7f000001/hook",
    ],
)
def test_ssrf_blocks_private_and_loopback_when_allow_private_false(
    tmp_path: Path,
    private_url: str,
) -> None:
    # Allowed when allow_private_targets=True (local/Docker default).
    assert validate_outbound_url(private_url, allow_private_targets=True) == private_url

    # Blocked when allow_private_targets=False.
    with pytest.raises(ValueError):
        validate_outbound_url(private_url, allow_private_targets=False)

    cfg_path = tmp_path / "ssrf.yaml"
    cfg_path.write_text(
        f"""
allow_private_targets: false
sources:
  - id: s1
    target_url: "{private_url}"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError):
        load_config(cfg_path)


def test_ssrf_dns_resolution_blocks_private_metadata_and_gaierror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def make_resolver(ip: str) -> Any:
        def _fake_getaddrinfo(*args: Any, **kwargs: Any) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80))]

        return _fake_getaddrinfo

    for disallowed in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.0.1"):
        monkeypatch.setattr(socket, "getaddrinfo", make_resolver(disallowed))
        with pytest.raises(ValueError):
            validate_outbound_url(
                "https://rebind.example.com/hook",
                allow_private_targets=False,
                resolve_dns=True,
            )

    def _fail_dns(*args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)
    with pytest.raises(ValueError, match="resolve"):
        validate_outbound_url(
            "https://missing.example.com/hook",
            allow_private_targets=False,
            resolve_dns=True,
        )

    monkeypatch.setattr(socket, "getaddrinfo", make_resolver("93.184.216.34"))
    assert (
        validate_outbound_url(
            "https://public.example.com/hook",
            allow_private_targets=False,
            resolve_dns=True,
        )
        == "https://public.example.com/hook"
    )


async def test_proxy_and_alerts_block_dns_ssrf_and_disable_redirects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called_urls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        if "redirect.example.com" in str(request.url):
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, json={"ok": True})

    def _resolve_private(*args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]

    # 1. Hostname resolving to metadata IP is blocked before any outbound request.
    monkeypatch.setattr(socket, "getaddrinfo", _resolve_private)
    cfg_ssrf = WGuardConfig(
        database_path=str(tmp_path / "ssrf_runtime.db"),
        allow_private_targets=False,
        global_alert_webhook_urls=["https://alert-rebind.example.com/hook"],
        sources=[SourceConfig(id="s1", target_url="https://rebind.example.com/hook")],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,  # Intentionally True to prove per-request override works.
    ) as upstream:
        app = create_app(cfg_ssrf, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post("/ingest/s1", json={"email": "a@example.com"})
                assert resp.status_code == 502
                assert "Blocked unsafe target URL" in resp.json()["detail"]

        alert = AlertPayload(
            alert_type="heartbeat_silence",
            source_id="s1",
            severity="critical",
            summary="silent",
            text="silent",
            content="silent",
            action_taken="silence_detected",
            silence_seconds=60.0,
            max_silence_seconds=30,
            timestamp=datetime.now(UTC),
        )
        delivered = await dispatch_alert(
            upstream,
            ["https://alert-rebind.example.com/hook"],
            alert,
            allow_private_targets=False,
        )
        assert delivered == []
        assert called_urls == []

    # 2. 302 redirect to cloud metadata IP is NOT followed.
    cfg_redir = WGuardConfig(
        database_path=str(tmp_path / "redir.db"),
        allow_private_targets=True,
        sources=[SourceConfig(id="r1", target_url="http://redirect.example.com/hook")],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    ) as upstream:
        app = create_app(cfg_redir, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post("/ingest/r1", json={"email": "a@example.com"})
                assert resp.status_code == 200
                assert resp.json()["downstream_status_code"] == 302
                assert called_urls == ["http://redirect.example.com/hook"]

        redir_alert = AlertPayload(
            alert_type="heartbeat_silence",
            source_id="r1",
            severity="critical",
            summary="silent",
            text="silent",
            content="silent",
            action_taken="silence_detected",
            silence_seconds=60.0,
            max_silence_seconds=30,
            timestamp=datetime.now(UTC),
        )
        redir_delivered = await dispatch_alert(
            upstream,
            ["http://redirect.example.com/alert"],
            redir_alert,
            allow_private_targets=True,
        )
        assert redir_delivered == []
        assert called_urls == [
            "http://redirect.example.com/hook",
            "http://redirect.example.com/alert",
        ]


# ---------------------------------------------------------------------------
# Vector 4: Secret leakage in config errors, logs, and forwarded headers
# ---------------------------------------------------------------------------


def test_secrets_never_leak_in_config_errors_repr_or_redact_url(tmp_path: Path) -> None:
    secret_val = "ULTRA_SECRET_HMAC_TOKEN_987654"
    url_secret = "WEBHOOK_PATH_SECRET_111"

    bad_yaml = tmp_path / "bad_secret.yaml"
    bad_yaml.write_text(
        f'sources: [\n  - id: bad\n    secret: "{secret_val}"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError) as yaml_exc:
        load_config(bad_yaml)
    assert secret_val not in str(yaml_exc.value)

    bad_userinfo = tmp_path / "bad_userinfo.yaml"
    bad_userinfo.write_text(
        f"""
sources:
  - id: bad_url
    target_url: "https://admin:{secret_val}@example.com/hook"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError) as userinfo_exc:
        load_config(bad_userinfo)
    assert secret_val not in str(userinfo_exc.value)

    cfg = WGuardConfig(
        database_path=str(tmp_path / "sec.db"),
        sources=[
            SourceConfig(
                id="sec_src",
                target_url="http://downstream.local/hook",
                hmac=HmacVerificationConfig(
                    header="X-Custom-Hmac",
                    secret=SecretStr(secret_val),
                    algorithm="sha256",
                    prefix="sha256=",
                ),
            )
        ],
    )
    assert secret_val not in repr(cfg)
    assert secret_val not in str(cfg)
    assert secret_val not in json.dumps(cfg.model_dump(mode="json"))

    redacted = redact_url(f"https://user:{secret_val}@hooks.example.com/T00/{url_secret}?tok=xyz")
    assert redacted == "https://hooks.example.com"
    assert secret_val not in redacted
    assert url_secret not in redacted
    assert "xyz" not in redacted


async def test_sensitive_headers_stripped_and_logs_redacted(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    hmac_secret = "LIVE_HMAC_SECRET_4242"
    url_token = "ALERT_TOKEN_SECRET_999"
    target_token = "TARGET_QUERY_SECRET_777"
    captured_proxy_headers: list[dict[str, str]] = []
    mock_app = create_mock_downstream_app()

    cfg = WGuardConfig(
        database_path=str(tmp_path / "headers.db"),
        global_alert_webhook_urls=[f"http://alerts.local/services/{url_token}?key={url_token}"],
        sources=[
            SourceConfig(
                id="signed",
                target_url=f"http://mock-downstream/agent/webhook?token={target_token}",
                hmac=HmacVerificationConfig(
                    header="X-Custom-Hmac",
                    secret=SecretStr(hmac_secret),
                    algorithm="sha256",
                    prefix="sha256=",
                ),
            ),
            SourceConfig(
                id="broken_target",
                target_url=f"http://down.local/hook?token={target_token}",
            ),
        ],
    )

    mock_transport = httpx.ASGITransport(app=mock_app)

    async def routing_handler(request: httpx.Request) -> httpx.Response:
        if "down.local" in str(request.url):
            raise httpx.ConnectError(f"boom {request.url}", request=request)
        if "alerts.local" in str(request.url):
            return httpx.Response(500, text="alert down")
        captured_proxy_headers.append({k.lower(): v for k, v in request.headers.items()})
        async with httpx.AsyncClient(
            transport=mock_transport, base_url="http://mock-downstream"
        ) as downstream:
            return await downstream.request(
                request.method,
                request.url,
                headers=request.headers,
                content=request.content,
            )

    raw_body = json.dumps({"email": "safe@example.com"}).encode("utf-8")
    inbound_headers = {
        "content-type": "application/json",
        "Authorization": "Bearer auth-secret-value",
        "Cookie": "session=cookie-secret-value",
        "Proxy-Authorization": "Basic proxy-secret-value",
        "X-Hub-Signature": "sha1=legacy-sig",
        "X-Hub-Signature-256": "sha256=meta-sig",
        "Stripe-Signature": "t=1,v1=stripe-sig",
        "X-Custom-Hmac": _sign_sha256(hmac_secret, raw_body),
        "Connection": "X-Hop-Secret",
        "X-Hop-Secret": "hop-secret-value",
        "X-Safe-Trace": "trace-123",
    }

    caplog.set_level(logging.INFO)
    async with httpx.AsyncClient(transport=httpx.MockTransport(routing_handler)) as upstream:
        app = create_app(cfg, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                ok_resp = await client.post(
                    "/ingest/signed", content=raw_body, headers=inbound_headers
                )
                assert ok_resp.status_code == 200

                err_resp = await client.post("/ingest/broken_target", json={"email": "a@b.com"})
                assert err_resp.status_code == 502
                assert target_token not in err_resp.text

        # Confirm mock downstream direct POST also strips sensitive headers.
        async with httpx.AsyncClient(
            transport=mock_transport, base_url="http://mock-downstream"
        ) as direct_mock:
            await direct_mock.post(
                "/agent/webhook",
                json={"direct": True},
                headers={
                    "Authorization": "Bearer direct-auth",
                    "Cookie": "sid=direct-cookie",
                    "X-Custom-Hmac": "direct-hmac",
                    "X-Api-Key": "direct-apikey",
                    "X-Safe": "keep-me",
                },
            )
            events = (await direct_mock.get("/events")).json()

        alert = AlertPayload(
            alert_type="schema_drift",
            source_id="signed",
            severity="critical",
            summary="drift",
            text="drift",
            content="drift",
            action_taken="blocked",
            timestamp=datetime.now(UTC),
        )
        await dispatch_alert(upstream, cfg.global_alert_webhook_urls, alert)

    assert len(captured_proxy_headers) == 1
    forwarded = captured_proxy_headers[0]
    for stripped in (
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-hub-signature",
        "x-hub-signature-256",
        "stripe-signature",
        "x-custom-hmac",
        "x-hop-secret",
    ):
        assert stripped not in forwarded, f"Header {stripped!r} leaked downstream!"
    assert forwarded["x-safe-trace"] == "trace-123"

    direct_headers = events["webhooks"][1]["headers"]
    for stripped in ("authorization", "cookie", "x-custom-hmac", "x-api-key"):
        assert stripped not in direct_headers
    assert direct_headers["x-safe"] == "keep-me"

    relevant_logs = "\n".join(
        record.getMessage()
        for record in caplog.records
        if record.name.startswith("webhook_drift_guard") or record.levelno >= logging.WARNING
    )
    assert "http://alerts.local returned HTTP 500" in relevant_logs
    for secret_str in (
        hmac_secret,
        url_token,
        target_token,
        "auth-secret-value",
        "cookie-secret-value",
        "proxy-secret-value",
        "direct-auth",
        "direct-cookie",
        "direct-hmac",
    ):
        assert secret_str not in relevant_logs


# ---------------------------------------------------------------------------
# Vector 5: SQLite concurrency & SQL injection safety
# ---------------------------------------------------------------------------


def test_store_uses_only_parameterized_sql() -> None:
    store_path = Path(__file__).resolve().parents[1] / "src" / "webhook_drift_guard" / "store.py"
    source = store_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"execute", "executescript", "executemany"} and node.args:
                sql_arg = node.args[0]
                assert not isinstance(sql_arg, ast.JoinedStr), "f-string SQL detected!"
                if isinstance(sql_arg, ast.Call) and isinstance(sql_arg.func, ast.Attribute):
                    assert sql_arg.func.attr != "format", ".format() SQL detected!"


async def test_sqlite_high_concurrency_burst_locks_once_and_counts_accurately(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "burst.db"
    cfg = WGuardConfig(
        database_path=str(db_path),
        sources=[SourceConfig(id="burst_src", target_url="http://downstream.local/hook")],
    )

    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    burst_size = 45
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as upstream:
        app = create_app(cfg, http_client=upstream, start_heartbeat=False)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                responses = await asyncio.gather(
                    *[
                        client.post(
                            "/ingest/burst_src", json={"email": f"u{i}@example.com", "n": i}
                        )
                        for i in range(burst_size)
                    ]
                )

                assert all(r.status_code == 200 for r in responses)
                statuses = [r.json()["status"] for r in responses]
                assert statuses.count("schema_locked") == 1
                assert statuses.count("forwarded") == burst_size - 1

                source_status = (await client.get("/sources/burst_src/status")).json()
                assert source_status["schema_locked"] is True
                assert source_status["total_payloads"] == burst_size
                assert source_status["drift_count"] == 0
                assert source_status["blocked_count"] == 0

    with closing(sqlite3.connect(str(db_path))) as conn:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        row_count = conn.execute("SELECT COUNT(*) FROM payload_history").fetchone()[0]
        assert row_count == burst_size


async def test_sql_injection_strings_safely_parameterized(tmp_path: Path) -> None:
    db_path = tmp_path / "sqli.db"
    store = AsyncDriftStore(db_path)
    await store.init_db()
    cfg = WGuardConfig(
        database_path=str(db_path),
        sources=[SourceConfig(id="safe_src", target_url="http://downstream.local/hook")],
    )

    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    sqli_id = "x'; DROP TABLE sources; --"
    sqli_payload = {
        "'; DROP TABLE sources; --": "1' OR '1'='1",
        "note": "Robert'); DROP TABLE payload_history;--",
        "nested": {"x' UNION SELECT 1--": "ok"},
    }

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as upstream:
            app = create_app(cfg, store=store, http_client=upstream, start_heartbeat=False)
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    bad_ingest = await client.post(f"/ingest/{sqli_id}", json={"a": 1})
                    assert bad_ingest.status_code == 404

                    bad_status = await client.get(f"/sources/{sqli_id}/status")
                    assert bad_status.status_code == 404

                    ok_ingest = await client.post("/ingest/safe_src", json=sqli_payload)
                    assert ok_ingest.status_code == 200
                    assert ok_ingest.json()["status"] == "schema_locked"

                    drift_ingest = await client.post(
                        "/ingest/safe_src",
                        json={"'; DROP TABLE sources; --": 123},
                    )
                    assert drift_ingest.status_code == 422

        statuses = read_source_statuses_sync(db_path)
        assert len(statuses) == 1
        assert statuses[0].source_id == "safe_src"
        assert statuses[0].total_payloads == 2
        assert statuses[0].drift_count == 1
        assert statuses[0].blocked_count == 1

        events = read_drift_events_sync(db_path)
        assert len(events) == 1
    finally:
        await store.close()
