"""Unit tests for Pydantic v2 config schema and YAML loader."""

from pathlib import Path

import pytest

from webhook_drift_guard.config import ConfigValidationError, load_config


def _write_yaml(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_load_valid_config_with_env_expansion_and_secret_masking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_TARGET_URL", "https://agent.example.com/hook")
    monkeypatch.setenv("TEST_HMAC_SECRET", "super-secret-value-123")
    monkeypatch.setenv("TEST_GLOBAL_ALERT", "https://alerts.example.com/global")

    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        """
version: "1"
database_path: custom.db
heartbeat_check_interval_seconds: 2.5
forward_timeout_seconds: 8.0
max_payload_bytes: 65536
allow_private_targets: false
global_alert_webhook_urls:
  - "${TEST_GLOBAL_ALERT}"
  - "https://alerts.example.com/shared"
sources:
  - id: meta_leads-1
    provider: meta
    target_url: "${TEST_TARGET_URL}"
    fail_open: true
    max_silence_seconds: 120
    alert_on_non_breaking: true
    alert_webhook_urls:
      - "https://alerts.example.com/shared"
      - "https://alerts.example.com/meta"
      - "${UNSET_PLACEHOLDER_VAR}"
    hmac:
      header: X-Hub-Signature-256
      secret: "${TEST_HMAC_SECRET}"
      algorithm: sha256
      prefix: "sha256="
""",
    )

    with pytest.raises(ConfigValidationError):
        # ${UNSET_PLACEHOLDER_VAR} stays unexpanded and fails URL validation cleanly
        load_config(cfg_path)

    cfg_path = _write_yaml(
        tmp_path / "wguard_ok.yaml",
        """
version: "1"
database_path: custom.db
heartbeat_check_interval_seconds: 2.5
forward_timeout_seconds: 8.0
max_payload_bytes: 65536
allow_private_targets: false
global_alert_webhook_urls:
  - "${TEST_GLOBAL_ALERT}"
  - "https://alerts.example.com/shared"
sources:
  - id: meta_leads-1
    provider: meta
    target_url: "${TEST_TARGET_URL}"
    fail_open: true
    max_silence_seconds: 120
    alert_on_non_breaking: true
    alert_webhook_urls:
      - "https://alerts.example.com/shared"
      - "https://alerts.example.com/meta"
    hmac:
      header: X-Hub-Signature-256
      secret: "${TEST_HMAC_SECRET}"
      algorithm: sha256
      prefix: "sha256="
""",
    )

    cfg = load_config(cfg_path)
    assert cfg.version == "1"
    assert cfg.database_path == "custom.db"
    assert cfg.heartbeat_check_interval_seconds == 2.5
    assert cfg.forward_timeout_seconds == 8.0
    assert cfg.max_payload_bytes == 65536
    assert cfg.allow_private_targets is False

    src = cfg.get_source("meta_leads-1")
    assert src is not None
    assert src.provider == "meta"
    assert src.target_url == "https://agent.example.com/hook"
    assert src.fail_open is True
    assert src.max_silence_seconds == 120
    assert src.alert_on_non_breaking is True
    assert src.hmac is not None
    assert src.hmac.secret.get_secret_value() == "super-secret-value-123"
    assert "super-secret-value-123" not in repr(src.hmac)
    assert "super-secret-value-123" not in str(cfg.model_dump())

    assert cfg.get_source("missing") is None
    assert cfg.get_alert_urls("meta_leads-1") == [
        "https://alerts.example.com/shared",
        "https://alerts.example.com/meta",
        "https://alerts.example.com/global",
    ]
    assert cfg.get_alert_urls("unknown") == [
        "https://alerts.example.com/global",
        "https://alerts.example.com/shared",
    ]


def test_env_expansion_preserves_unset_placeholder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("UNSET_PROVIDER_NAME", raising=False)
    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        """
sources:
  - id: stripe-events
    provider: "${UNSET_PROVIDER_NAME}"
    target_url: "http://localhost:9000/webhook"
""",
    )

    cfg = load_config(cfg_path)
    src = cfg.get_source("stripe-events")
    assert src is not None
    assert src.provider == "${UNSET_PROVIDER_NAME}"


def test_duplicate_source_ids_rejected(tmp_path: Path) -> None:
    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        """
sources:
  - id: hubspot
    target_url: "https://example.com/a"
  - id: hubspot
    target_url: "https://example.com/b"
""",
    )
    with pytest.raises(ConfigValidationError, match="Duplicate source id"):
        load_config(cfg_path)


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "http://",
        "not-a-url",
        "javascript:alert(1)",
    ],
)
def test_invalid_url_schemes_rejected(tmp_path: Path, bad_url: str) -> None:
    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        f"""
sources:
  - id: valid_id
    target_url: "{bad_url}"
""",
    )
    with pytest.raises(ConfigValidationError, match="Invalid URL"):
        load_config(cfg_path)


def test_invalid_alert_url_rejected(tmp_path: Path) -> None:
    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        """
global_alert_webhook_urls:
  - "ftp://bad.example.com/alert"
sources:
  - id: valid_id
    target_url: "https://example.com/hook"
""",
    )
    with pytest.raises(ConfigValidationError, match="Invalid URL"):
        load_config(cfg_path)


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "has space",
        "bad/slash",
        "bad.dot",
        "a" * 65,
        "trailing\n",
    ],
)
def test_invalid_source_slug_rejected(tmp_path: Path, bad_id: str) -> None:
    cfg_path = _write_yaml(
        tmp_path / "wguard.yaml",
        f"""
sources:
  - id: {bad_id!r}
    target_url: "https://example.com/hook"
""",
    )
    with pytest.raises(ConfigValidationError):
        load_config(cfg_path)


def test_empty_sources_rejected(tmp_path: Path) -> None:
    cfg_path = _write_yaml(tmp_path / "wguard.yaml", "sources: []\n")
    with pytest.raises(ConfigValidationError):
        load_config(cfg_path)


def test_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigValidationError, match="not found"):
        load_config(tmp_path / "does_not_exist.yaml")


def test_malformed_yaml_raises_config_error(tmp_path: Path) -> None:
    cfg_path = _write_yaml(tmp_path / "broken.yaml", "sources: [\n  - id: unclosed\n")
    with pytest.raises(ConfigValidationError, match="Invalid YAML"):
        load_config(cfg_path)


def test_non_mapping_yaml_raises_config_error(tmp_path: Path) -> None:
    cfg_path = _write_yaml(tmp_path / "list.yaml", "- item1\n- item2\n")
    with pytest.raises(ConfigValidationError, match="YAML mapping"):
        load_config(cfg_path)


def test_validation_error_does_not_leak_secret(tmp_path: Path) -> None:
    cfg_path = _write_yaml(
        tmp_path / "bad_hmac.yaml",
        """
sources:
  - id: stripe
    target_url: "https://example.com/hook"
    hmac:
      secret: "TOP_SECRET_VALUE_XYZ"
      algorithm: md5
""",
    )
    with pytest.raises(ConfigValidationError) as exc_info:
        load_config(cfg_path)
    assert "TOP_SECRET_VALUE_XYZ" not in str(exc_info.value)
