"""Tests for the wguard Typer + Rich CLI."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from webhook_drift_guard.cli import app
from webhook_drift_guard.config import SourceConfig, load_config
from webhook_drift_guard.models import DriftIssue, DriftKind, DriftReport, DriftSeverity
from webhook_drift_guard.store import AsyncDriftStore

runner = CliRunner()


def test_help_lists_all_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("init", "validate", "start", "status", "simulate"):
        assert cmd in result.stdout


def test_init_creates_valid_yaml_and_refuses_overwrite(tmp_path: Path) -> None:
    cfg_path = tmp_path / "wguard.yaml"

    # Initial creation succeeds and passes load_config + `wguard validate`.
    init_res = runner.invoke(app, ["init", "-o", str(cfg_path)])
    assert init_res.exit_code == 0
    assert cfg_path.exists()

    parsed = load_config(cfg_path)
    providers = {src.provider for src in parsed.sources}
    assert {"meta", "stripe", "gohighlevel"}.issubset(providers)

    validate_res = runner.invoke(app, ["validate", "-c", str(cfg_path)])
    assert validate_res.exit_code == 0
    for src in parsed.sources:
        assert src.id in validate_res.stdout
    assert "HMAC" in validate_res.stdout

    # Refuses overwrite without --force.
    refuse_res = runner.invoke(app, ["init", "--output", str(cfg_path)])
    assert refuse_res.exit_code == 1
    assert "overwrite" in refuse_res.stdout.lower()

    # Overwrites cleanly when --force is supplied.
    force_res = runner.invoke(app, ["init", "-o", str(cfg_path), "--force"])
    assert force_res.exit_code == 0
    assert cfg_path.exists()


def test_validate_fails_on_missing_and_invalid_yaml(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    res_missing = runner.invoke(app, ["validate", "-c", str(missing)])
    assert res_missing.exit_code == 1
    assert "Configuration Error" in res_missing.stdout

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("sources: [invalid: yaml", encoding="utf-8")
    res_bad = runner.invoke(app, ["validate", "-c", str(bad_yaml)])
    assert res_bad.exit_code == 1
    assert "Configuration Error" in res_bad.stdout

    bad_schema = tmp_path / "bad_schema.yaml"
    bad_schema.write_text("version: '1'\nsources: []\n", encoding="utf-8")
    res_schema = runner.invoke(app, ["validate", "-c", str(bad_schema)])
    assert res_schema.exit_code == 1
    assert "Configuration Error" in res_schema.stdout


def test_start_invalid_config_and_valid_mocked_uvicorn(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    res_invalid = runner.invoke(app, ["start", "-c", str(missing)])
    assert res_invalid.exit_code == 1

    cfg_path = tmp_path / "wguard.yaml"
    assert runner.invoke(app, ["init", "-o", str(cfg_path)]).exit_code == 0

    with patch("webhook_drift_guard.cli.uvicorn.run") as mock_run:
        res_valid = runner.invoke(
            app,
            ["start", "-c", str(cfg_path), "--host", "0.0.0.0", "--port", "9090"],
        )
    assert res_valid.exit_code == 0
    assert "Starting wguard Proxy" in res_valid.stdout
    mock_run.assert_called_once()
    _, kwargs = mock_run.call_args
    assert kwargs["host"] == "0.0.0.0"
    assert kwargs["port"] == 9090


def test_status_missing_db_exits_one(tmp_path: Path) -> None:
    missing_db = tmp_path / "no_such.db"
    result = runner.invoke(app, ["status", "--db", str(missing_db)])
    assert result.exit_code == 1
    assert "not found" in result.stdout.lower()


async def test_status_renders_populated_source_table(tmp_path: Path) -> None:
    db_path = tmp_path / "status.db"
    store = AsyncDriftStore(db_path)
    await store.init_db()
    try:
        sources = [
            SourceConfig(
                id="meta_ok",
                provider="meta",
                target_url="http://downstream.local/meta",
                max_silence_seconds=3600,
            ),
            SourceConfig(
                id="stripe_silent",
                provider="stripe",
                target_url="http://downstream.local/stripe",
                max_silence_seconds=60,
            ),
            SourceConfig(
                id="ghl_waiting",
                provider="gohighlevel",
                target_url="http://downstream.local/ghl",
                max_silence_seconds=3600,
            ),
        ]
        await store.sync_sources(sources)

        now = datetime.now(UTC)
        await store.lock_schema_if_unset(
            "meta_ok",
            {"type": "object", "nullable": False, "required": ["email"], "properties": {}},
            locked_at=now,
        )
        drift_report = DriftReport(
            source_id="meta_ok",
            has_breaking_drift=True,
            has_any_drift=True,
            issues=[
                DriftIssue(
                    path="$.email",
                    kind=DriftKind.MISSING_REQUIRED,
                    severity=DriftSeverity.BREAKING,
                    expected_type="string",
                    actual_type=None,
                    message="Missing required field '$.email'.",
                )
            ],
            evaluated_ms=0.25,
            timestamp=now,
        )
        await store.record_ingest(
            source_id="meta_ok",
            payload_hash="abc123",
            payload_preview='{"ok": true}',
            forwarded=False,
            drift_report=drift_report,
            action_taken="blocked",
            received_at=now,
        )
        await store.record_ingest(
            source_id="stripe_silent",
            payload_hash="def456",
            payload_preview='{"event": "invoice.paid"}',
            forwarded=True,
            drift_report=None,
            action_taken="forwarded",
            received_at=now - timedelta(seconds=300),
        )
    finally:
        await store.close()

    result = runner.invoke(app, ["status", "--db", str(db_path)])
    assert result.exit_code == 0
    out = result.stdout
    for token in (
        "meta_ok",
        "meta",
        "LOCKED",
        "OK",
        "stripe_silent",
        "stripe",
        "SILENT",
        "ghl_waiting",
        "gohighlevel",
        "PENDING",
        "WAITING",
    ):
        assert token in out, f"Missing expected token {token!r} in output:\n{out}"


def test_simulate_runs_end_to_end_and_reports_drift() -> None:
    result = runner.invoke(app, ["simulate"])
    assert result.exit_code == 0
    out = result.stdout
    assert "schema_locked" in out
    assert "blocked" in out
    assert "$.email" in out
    assert "missing_required" in out
    assert "$.budget" in out
    assert "type_mismatch" in out
    assert "$.phone" in out
    assert "unexpected_null" in out
    assert "evaluated_ms" in out
    assert "schema_drift" in out
    assert "critical" in out
