"""Pydantic v2 configuration schema and YAML loader for wguard.yaml."""

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, SecretStr, ValidationError, field_validator, model_validator

from webhook_drift_guard.security import validate_outbound_url

_SOURCE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z")
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigValidationError(ValueError):
    """Raised when configuration loading or validation fails."""


def _validate_http_url(url: str) -> str:
    return validate_outbound_url(url, allow_private_targets=True, resolve_dns=False)


def _expand_env_vars(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV_VAR_RE.sub(
            lambda match: (
                os.environ[match.group(1)] if match.group(1) in os.environ else match.group(0)
            ),
            value,
        )
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_expand_env_vars(item) for item in value)
    return value


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_input=False, include_url=False):
        loc = ".".join(str(item) for item in err.get("loc", ()))
        msg = err.get("msg", "Invalid value")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts)


class HmacVerificationConfig(BaseModel):
    header: str = "X-Hub-Signature-256"
    secret: SecretStr
    algorithm: Literal["sha256", "sha1"] = "sha256"
    prefix: str = "sha256="


class SourceConfig(BaseModel):
    id: str
    provider: str = "generic"
    target_url: str
    fail_open: bool = False
    max_silence_seconds: int = Field(default=3600, ge=1)
    alert_webhook_urls: list[str] = Field(default_factory=list)
    hmac: HmacVerificationConfig | None = None
    alert_on_non_breaking: bool = False

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _SOURCE_ID_RE.fullmatch(value):
            raise ValueError("Source id must be 1-64 characters matching [a-zA-Z0-9_-].")
        return value

    @field_validator("target_url")
    @classmethod
    def _validate_target_url(cls, value: str) -> str:
        return _validate_http_url(value)

    @field_validator("alert_webhook_urls")
    @classmethod
    def _validate_alert_webhook_urls(cls, values: list[str]) -> list[str]:
        return [_validate_http_url(url) for url in values]


class WGuardConfig(BaseModel):
    version: str = "1"
    database_path: str = "wguard.db"
    heartbeat_check_interval_seconds: float = Field(default=5.0, gt=0)
    forward_timeout_seconds: float = Field(default=10.0, gt=0)
    max_payload_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    allow_private_targets: bool = True
    global_alert_webhook_urls: list[str] = Field(default_factory=list)
    sources: list[SourceConfig] = Field(min_length=1)

    @field_validator("global_alert_webhook_urls")
    @classmethod
    def _validate_global_alert_webhook_urls(cls, values: list[str]) -> list[str]:
        return [_validate_http_url(url) for url in values]

    @model_validator(mode="after")
    def _validate_sources_and_urls(self) -> "WGuardConfig":
        seen: set[str] = set()
        for alert_url in self.global_alert_webhook_urls:
            validate_outbound_url(
                alert_url,
                allow_private_targets=self.allow_private_targets,
                resolve_dns=False,
            )
        for source in self.sources:
            if source.id in seen:
                raise ValueError(f"Duplicate source id '{source.id}' in configuration.")
            seen.add(source.id)
            validate_outbound_url(
                source.target_url,
                allow_private_targets=self.allow_private_targets,
                resolve_dns=False,
            )
            for alert_url in source.alert_webhook_urls:
                validate_outbound_url(
                    alert_url,
                    allow_private_targets=self.allow_private_targets,
                    resolve_dns=False,
                )
        return self

    def get_source(self, source_id: str) -> SourceConfig | None:
        for source in self.sources:
            if source.id == source_id:
                return source
        return None

    def get_alert_urls(self, source_id: str) -> list[str]:
        source = self.get_source(source_id)
        combined: list[str] = []
        if source is not None:
            combined.extend(source.alert_webhook_urls)
        combined.extend(self.global_alert_webhook_urls)
        return list(dict.fromkeys(combined))


def load_config(path: str | Path) -> WGuardConfig:
    """Load, expand env vars, and validate a wguard.yaml configuration file."""
    config_path = Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigValidationError(f"Configuration file not found: {config_path}") from exc
    except OSError as exc:
        raise ConfigValidationError(
            f"Failed to read configuration file '{config_path}': {exc}"
        ) from exc

    try:
        raw_data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", None) or "syntax error"
        raise ConfigValidationError(f"Invalid YAML in '{config_path}': {problem}") from exc

    if not isinstance(raw_data, dict):
        raise ConfigValidationError(
            f"Configuration file '{config_path}' must contain a YAML mapping at the root."
        )

    expanded = _expand_env_vars(raw_data)
    try:
        return WGuardConfig.model_validate(expanded)
    except ValidationError as exc:
        details = _format_validation_error(exc)
        raise ConfigValidationError(f"Configuration validation failed: {details}") from exc
