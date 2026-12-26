"""Pydantic v2 data models for drift detection, health status, and alerts."""

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel


class DriftSeverity(StrEnum):
    BREAKING = "breaking"
    NON_BREAKING = "non_breaking"


class DriftKind(StrEnum):
    MISSING_REQUIRED = "missing_required"
    TYPE_MISMATCH = "type_mismatch"
    UNEXPECTED_NULL = "unexpected_null"
    ADDED_FIELD = "added_field"


class DriftIssue(BaseModel):
    path: str
    kind: DriftKind
    severity: DriftSeverity
    expected_type: str | None = None
    actual_type: str | None = None
    message: str


class DriftReport(BaseModel):
    source_id: str
    has_breaking_drift: bool
    has_any_drift: bool
    issues: list[DriftIssue]
    evaluated_ms: float = 0.0
    timestamp: datetime


class SourceHealthStatus(BaseModel):
    source_id: str
    provider: str = "generic"
    target_url: str
    fail_open: bool
    max_silence_seconds: int
    schema_locked: bool
    last_seen_at: datetime | None = None
    seconds_since_last_seen: float | None = None
    is_silent: bool = False
    total_payloads: int = 0
    drift_count: int = 0
    blocked_count: int = 0


class AlertPayload(BaseModel):
    alert_type: Literal["schema_drift", "heartbeat_silence"]
    source_id: str
    severity: Literal["critical", "warning", "info"]
    summary: str
    text: str
    content: str
    action_taken: Literal["forwarded", "blocked", "silence_detected"]
    drift_report: DriftReport | None = None
    silence_seconds: float | None = None
    max_silence_seconds: int | None = None
    timestamp: datetime
