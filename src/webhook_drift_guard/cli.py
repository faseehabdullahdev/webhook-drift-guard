"""Typer + Rich CLI for webhook-drift-guard."""

import asyncio
import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx
import typer
import uvicorn
from fastapi import FastAPI, Request
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from webhook_drift_guard import __version__
from webhook_drift_guard.config import (
    ConfigValidationError,
    SourceConfig,
    WGuardConfig,
    load_config,
)
from webhook_drift_guard.models import SourceHealthStatus
from webhook_drift_guard.proxy import create_app
from webhook_drift_guard.store import read_source_statuses_sync

app = typer.Typer(
    name="wguard",
    help="Webhook Schema Drift Monitor, Heartbeat & Guard Proxy.",
    no_args_is_help=True,
)

_DEFAULT_CONFIG_YAML = """\
# webhook-drift-guard configuration
# Docs: https://github.com/webhook-drift-guard/webhook-drift-guard

version: "1"
database_path: "wguard.db"
heartbeat_check_interval_seconds: 5.0
forward_timeout_seconds: 10.0
max_payload_bytes: 1048576
allow_private_targets: true

# Alert destinations shared across all sources (Slack, Discord, PagerDuty, etc.)
global_alert_webhook_urls:
  - "https://hooks.example.com/services/wguard-alerts"

sources:
  # Meta Lead Ads: strict guard mode with HMAC-SHA256 verification
  - id: meta_lead_ads
    provider: meta
    target_url: "http://127.0.0.1:9000/webhooks/meta-leads"
    fail_open: false
    max_silence_seconds: 3600
    alert_on_non_breaking: false
    hmac:
      header: "X-Hub-Signature-256"
      secret: "${META_APP_SECRET}"
      algorithm: sha256
      prefix: "sha256="

  # Stripe: strict guard mode with Stripe-Signature verification
  - id: stripe_events
    provider: stripe
    target_url: "http://127.0.0.1:9000/webhooks/stripe"
    fail_open: false
    max_silence_seconds: 1800
    alert_on_non_breaking: false
    hmac:
      header: "Stripe-Signature"
      secret: "${STRIPE_WEBHOOK_SECRET}"
      algorithm: sha256
      prefix: ""

  # GoHighLevel: fail-open mode so leads keep flowing while drift alerts fire
  - id: ghl_contacts
    provider: gohighlevel
    target_url: "http://127.0.0.1:9000/webhooks/ghl"
    fail_open: true
    max_silence_seconds: 7200
    alert_on_non_breaking: true
"""


def _load_or_exit(config_path: str, console: Console) -> WGuardConfig:
    try:
        return load_config(config_path)
    except ConfigValidationError as exc:
        console.print(
            Panel(
                str(exc),
                title="[bold red]Configuration Error[/bold red]",
                border_style="red",
            )
        )
        raise typer.Exit(code=1) from exc


def _format_hmac_status(source: SourceConfig) -> str:
    if source.hmac is None:
        return "[dim]OFF[/dim]"
    return f"[green]ON[/green] ({source.hmac.algorithm}, {source.hmac.header})"


def _format_last_seen(status: SourceHealthStatus) -> str:
    if status.last_seen_at is None:
        return "[dim]never[/dim]"
    if status.seconds_since_last_seen is not None:
        elapsed = max(0.0, status.seconds_since_last_seen)
        if elapsed < 60:
            return f"{elapsed:.0f}s ago"
        if elapsed < 3600:
            return f"{elapsed / 60:.0f}m ago"
        if elapsed < 86400:
            return f"{elapsed / 3600:.1f}h ago"
        return f"{elapsed / 86400:.1f}d ago"
    return status.last_seen_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _format_health(status: SourceHealthStatus) -> Text:
    if status.is_silent:
        return Text("SILENT", style="bold red")
    if status.last_seen_at is None:
        return Text("WAITING", style="bold yellow")
    return Text("OK", style="bold green")


def _build_validate_table(cfg: WGuardConfig, config_path: Path) -> Table:
    table = Table(
        title=f"Validated Configuration — {config_path}",
        show_header=True,
        header_style="bold cyan",
        padding=(0, 1),
    )
    table.add_column("Source", style="bold", no_wrap=True)
    table.add_column("Provider", no_wrap=True)
    table.add_column("fail_open", justify="center", no_wrap=True)
    table.add_column("max_silence_seconds", justify="right", overflow="fold")
    table.add_column("HMAC", overflow="fold")
    table.add_column("Target URL", overflow="fold")

    for src in cfg.sources:
        fail_open_label = "[yellow]true[/yellow]" if src.fail_open else "[green]false[/green]"
        table.add_row(
            src.id,
            src.provider,
            fail_open_label,
            str(src.max_silence_seconds),
            _format_hmac_status(src),
            src.target_url,
        )
    return table


def _build_status_table(statuses: list[SourceHealthStatus], db_path: Path) -> Table:
    table = Table(
        title=f"Webhook Source Status — {db_path}",
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        padding=(0, 0),
    )
    table.add_column("Source", style="bold", no_wrap=True)
    table.add_column("Provider", no_wrap=True)
    table.add_column("Schema", justify="center", no_wrap=True)
    table.add_column("Last Seen", no_wrap=True)
    table.add_column("Health", justify="center", no_wrap=True)
    table.add_column("Payloads", justify="right", no_wrap=True)
    table.add_column("Drifts", justify="right", no_wrap=True)
    table.add_column("Blocked", justify="right", no_wrap=True)

    for st in statuses:
        schema_text = (
            Text("LOCKED", style="bold green")
            if st.schema_locked
            else Text("PENDING", style="dim yellow")
        )
        drift_style = "bold yellow" if st.drift_count > 0 else ""
        blocked_style = "bold red" if st.blocked_count > 0 else ""
        table.add_row(
            st.source_id,
            st.provider,
            schema_text,
            _format_last_seen(st),
            _format_health(st),
            str(st.total_payloads),
            Text(str(st.drift_count), style=drift_style),
            Text(str(st.blocked_count), style=blocked_style),
        )
    return table


@app.command("init")
def init_config(
    output: Annotated[
        str,
        typer.Option("--output", "-o", help="Path to write the starter configuration file."),
    ] = "wguard.yaml",
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing configuration file."),
    ] = False,
) -> None:
    """Generate a starter wguard.yaml with realistic Meta, Stripe, and GoHighLevel sources."""
    console = Console()
    out_path = Path(output)

    if out_path.exists() and not force:
        console.print(
            Panel(
                f"File already exists: [bold]{out_path}[/bold]\n"
                "Pass [bold]--force[/bold] to overwrite it.",
                title="[bold red]Refusing to Overwrite[/bold red]",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_DEFAULT_CONFIG_YAML, encoding="utf-8")
    console.print(
        Panel(
            f"Created starter configuration at [bold green]{out_path}[/bold green].\n"
            f"Next steps:\n"
            f"  1. Validate: [cyan]wguard validate -c {out_path}[/cyan]\n"
            f"  2. Start:    [cyan]wguard start -c {out_path}[/cyan]",
            title="[bold green]wguard initialized[/bold green]",
            border_style="green",
        )
    )


@app.command("validate")
def validate_config(
    config: Annotated[
        str,
        typer.Option("--config", "-c", help="Path to the wguard YAML configuration file."),
    ] = "wguard.yaml",
) -> None:
    """Load and validate a wguard.yaml configuration file."""
    console = Console()
    cfg = _load_or_exit(config, console)
    console.print(_build_validate_table(cfg, Path(config)))
    console.print(
        f"[bold green]OK[/bold green] — {len(cfg.sources)} source(s) valid "
        f"(database: [cyan]{cfg.database_path}[/cyan], "
        f"alerts: {len(cfg.global_alert_webhook_urls)} global webhook(s))."
    )


@app.command("start")
def start_proxy(
    config: Annotated[
        str,
        typer.Option("--config", "-c", help="Path to the wguard YAML configuration file."),
    ] = "wguard.yaml",
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host address."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="Bind TCP port."),
    ] = 8081,
) -> None:
    """Start the webhook-drift-guard FastAPI reverse proxy."""
    console = Console()
    cfg = _load_or_exit(config, console)
    console.print(
        Panel(
            f"[bold]webhook-drift-guard[/bold] v{__version__}\n"
            f"Config:   [cyan]{config}[/cyan]\n"
            f"Database: [cyan]{cfg.database_path}[/cyan]\n"
            f"Sources:  [bold]{len(cfg.sources)}[/bold] configured\n"
            f"Listen:   [green]http://{host}:{port}[/green]\n"
            f"Ingest:   [dim]http://{host}:{port}/ingest/<source_id>[/dim]",
            title="[bold cyan]Starting wguard Proxy[/bold cyan]",
            border_style="cyan",
        )
    )
    proxy_app = create_app(cfg)
    uvicorn.run(proxy_app, host=host, port=port)


@app.command("status")
def show_status(
    db: Annotated[
        str,
        typer.Option("--db", help="Path to the wguard SQLite database file."),
    ] = "wguard.db",
) -> None:
    """Show schema lock state, heartbeat health, and drift counters from the SQLite database."""
    console = Console()
    db_path = Path(db)
    if not db_path.exists():
        console.print(
            Panel(
                f"Database file not found: [bold]{db_path}[/bold]\n"
                "Start the proxy first or pass a valid path with [bold]--db[/bold].",
                title="[bold red]Database Not Found[/bold red]",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    statuses = read_source_statuses_sync(db_path)
    if not statuses:
        console.print(f"[yellow]No sources recorded in {db_path}.[/yellow]")
        return

    console.print(_build_status_table(statuses, db_path))


async def _run_simulation() -> dict[str, object]:
    forwarded_payloads: list[dict[str, object]] = []
    captured_alerts: list[dict[str, object]] = []

    mock_app = FastAPI(title="wguard-simulate-mock")

    @mock_app.post("/downstream/leads")
    async def mock_downstream(request: Request) -> dict[str, bool]:
        forwarded_payloads.append(await request.json())
        return {"accepted": True}

    @mock_app.post("/alerts")
    async def mock_alert_sink(request: Request) -> dict[str, bool]:
        captured_alerts.append(await request.json())
        return {"received": True}

    valid_payload = {
        "lead_id": "lead_90421",
        "full_name": "Jordan Rivera",
        "email": "jordan.rivera@example.com",
        "phone": "+1-555-0148",
        "budget": 15000,
        "campaign": "q4_meta_retargeting",
    }
    drifted_payload = {
        "lead_id": "lead_90422",
        "full_name": "Jordan Rivera",
        "phone": None,
        "budget": "$15,000",
        "campaign": "q4_meta_retargeting",
    }

    with tempfile.TemporaryDirectory(prefix="wguard-sim-") as tmp_dir:
        db_path = Path(tmp_dir) / "simulate.db"
        cfg = WGuardConfig(
            database_path=str(db_path),
            global_alert_webhook_urls=["http://mock.local/alerts"],
            sources=[
                SourceConfig(
                    id="meta_lead_ads",
                    provider="meta",
                    target_url="http://mock.local/downstream/leads",
                    fail_open=False,
                    max_silence_seconds=3600,
                )
            ],
        )

        mock_transport = httpx.ASGITransport(app=mock_app)
        async with httpx.AsyncClient(
            transport=mock_transport,
            base_url="http://mock.local",
        ) as upstream_client:
            proxy_app = create_app(cfg, http_client=upstream_client, start_heartbeat=False)
            async with proxy_app.router.lifespan_context(proxy_app):
                proxy_transport = httpx.ASGITransport(app=proxy_app)
                async with httpx.AsyncClient(
                    transport=proxy_transport,
                    base_url="http://wguard.local",
                ) as client:
                    lock_resp = await client.post("/ingest/meta_lead_ads", json=valid_payload)
                    drift_resp = await client.post("/ingest/meta_lead_ads", json=drifted_payload)

    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "lock_status_code": lock_resp.status_code,
        "lock_body": lock_resp.json(),
        "lock_eval_ms": float(lock_resp.headers.get("x-wguard-eval-ms", "0")),
        "drift_status_code": drift_resp.status_code,
        "drift_body": drift_resp.json(),
        "drift_eval_ms": float(drift_resp.headers.get("x-wguard-eval-ms", "0")),
        "forwarded_payloads": forwarded_payloads,
        "captured_alerts": captured_alerts,
    }


@app.command("simulate")
def simulate() -> None:
    """Run a self-contained in-memory demo showing schema lock, drift block, and alerting."""
    console = Console()
    result = asyncio.run(_run_simulation())

    lock_code = int(result["lock_status_code"])  # type: ignore[arg-type]
    lock_body = result["lock_body"]
    lock_eval_ms = float(result["lock_eval_ms"])  # type: ignore[arg-type]
    drift_code = int(result["drift_status_code"])  # type: ignore[arg-type]
    drift_body = result["drift_body"]
    drift_eval_ms = float(result["drift_eval_ms"])  # type: ignore[arg-type]
    forwarded = result["forwarded_payloads"]
    alerts = result["captured_alerts"]

    assert isinstance(lock_body, dict)
    assert isinstance(drift_body, dict)
    assert isinstance(forwarded, list)
    assert isinstance(alerts, list)

    report = drift_body.get("drift_report") or {}
    issues = report.get("issues", [])
    report_eval_ms = float(report.get("evaluated_ms", drift_eval_ms))

    console.print(
        Panel(
            "In-memory simulation using [cyan]httpx.ASGITransport[/cyan] "
            "(zero open ports, temporary SQLite DB cleaned on exit).",
            title="[bold cyan]wguard simulate[/bold cyan]",
            border_style="cyan",
        )
    )

    console.print(
        Panel(
            f"HTTP [bold green]{lock_code}[/bold green] — "
            f"status: [bold green]{lock_body.get('status')}[/bold green] "
            f"(schema LOCKED)\n"
            f"Source: [bold]meta_lead_ads[/bold] | "
            f"Downstream forwarded: [bold]{len(forwarded)}[/bold] | "
            f"evaluated_ms: [cyan]{lock_eval_ms:.3f} ms[/cyan]",
            title="[bold green]Step 1 — Valid Lead Webhook[/bold green]",
            border_style="green",
        )
    )

    console.print(
        Panel(
            f"HTTP [bold red]{drift_code}[/bold red] — "
            f"status: [bold red]{drift_body.get('status')}[/bold red] "
            f"(breaking drift prevented from reaching downstream)\n"
            f"Issues detected: [bold]{len(issues)}[/bold] | "
            f"evaluated_ms: [cyan]{report_eval_ms:.3f} ms[/cyan]",
            title="[bold red]Step 2 — Drifted Lead Webhook[/bold red]",
            border_style="red",
        )
    )

    diff_table = Table(
        title=f"Detected Schema Drift Diff ({report_eval_ms:.3f} ms)",
        show_header=True,
        header_style="bold magenta",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        padding=(0, 0),
    )
    diff_table.add_column("Path", style="bold", no_wrap=True)
    diff_table.add_column("Kind", no_wrap=True)
    diff_table.add_column("Severity", justify="center", no_wrap=True)
    diff_table.add_column("Expected", no_wrap=True)
    diff_table.add_column("Actual", no_wrap=True)
    diff_table.add_column("Message")

    for issue in issues:
        severity = str(issue.get("severity", ""))
        sev_text = (
            Text(severity, style="bold red")
            if severity == "breaking"
            else Text(severity, style="yellow")
        )
        diff_table.add_row(
            str(issue.get("path", "")),
            str(issue.get("kind", "")),
            sev_text,
            str(issue.get("expected_type") or "-"),
            str(issue.get("actual_type") or "-"),
            str(issue.get("message", "")),
        )
    console.print(diff_table)

    if alerts:
        alert = alerts[0]
        alert_preview = json.dumps(
            {
                "alert_type": alert.get("alert_type"),
                "source_id": alert.get("source_id"),
                "severity": alert.get("severity"),
                "action_taken": alert.get("action_taken"),
                "summary": alert.get("summary"),
            },
            indent=2,
        )
        console.print(
            Panel(
                alert_preview,
                title="[bold yellow]Step 3 — Captured Alert Sink Payload[/bold yellow]",
                border_style="yellow",
            )
        )
    else:
        console.print("[red]No alert captured by mock alert sink.[/red]")
