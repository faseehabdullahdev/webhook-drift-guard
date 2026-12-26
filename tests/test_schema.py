"""Unit tests for deterministic schema inference and recursive drift diffing."""

import json

import pytest

from webhook_drift_guard.models import DriftKind, DriftSeverity
from webhook_drift_guard.schema import (
    MAX_SCHEMA_DEPTH,
    SchemaDepthExceededError,
    _json_type,
    diff_payload,
    infer_schema,
)


def test_json_type_bool_before_int() -> None:
    assert _json_type(True) == "boolean"
    assert _json_type(False) == "boolean"
    assert _json_type(0) == "integer"
    assert _json_type(42) == "integer"
    assert _json_type(3.14) == "number"
    assert _json_type("abc") == "string"
    assert _json_type(None) == "null"
    assert _json_type({}) == "object"
    assert _json_type([]) == "array"


def test_infer_schema_is_deterministic() -> None:
    payload_a = {
        "z_flag": True,
        "a_user": {"phone": "555-0100", "email": "lead@example.com"},
        "count": 3,
        "score": 9.5,
        "middle_name": None,
        "tags": ["vip", "meta"],
    }
    payload_b = {
        "tags": ["vip", "meta"],
        "middle_name": None,
        "score": 9.5,
        "count": 3,
        "a_user": {"email": "lead@example.com", "phone": "555-0100"},
        "z_flag": True,
    }
    schema_a = infer_schema(payload_a)
    schema_b = infer_schema(payload_b)
    assert json.dumps(schema_a) == json.dumps(schema_b)
    assert list(schema_a["properties"].keys()) == [
        "a_user",
        "count",
        "middle_name",
        "score",
        "tags",
        "z_flag",
    ]
    assert schema_a["required"] == list(schema_a["properties"].keys())
    assert schema_a["properties"]["z_flag"] == {"type": "boolean", "nullable": False}
    assert schema_a["properties"]["count"] == {"type": "integer", "nullable": False}
    assert schema_a["properties"]["score"] == {"type": "number", "nullable": False}
    assert schema_a["properties"]["middle_name"] == {"type": "null", "nullable": True}


def test_clean_match_and_numeric_widening() -> None:
    locked = infer_schema({"id": 1, "amount": 12.5, "active": True, "note": None})
    report = diff_payload(
        locked,
        {"id": 99, "amount": 10, "active": False, "note": None},
        source_id="stripe",
    )
    assert report.has_breaking_drift is False
    assert report.has_any_drift is False
    assert report.issues == []


def test_missing_required_and_nested_object_drift() -> None:
    locked = infer_schema(
        {
            "email": "a@example.com",
            "lead": {"name": "Alice", "phone": "+15551234567"},
        }
    )
    incoming = {"lead": {"name": "Alice"}}
    report = diff_payload(locked, incoming, source_id="meta_leads")
    assert report.has_breaking_drift is True
    assert report.has_any_drift is True
    by_path = {issue.path: issue for issue in report.issues}
    assert by_path["$.email"].kind == DriftKind.MISSING_REQUIRED
    assert by_path["$.email"].severity == DriftSeverity.BREAKING
    assert by_path["$.lead.phone"].kind == DriftKind.MISSING_REQUIRED
    assert by_path["$.lead.phone"].severity == DriftSeverity.BREAKING


def test_type_mismatches_and_bool_int_strictness() -> None:
    locked = infer_schema(
        {
            "email": "a@example.com",
            "count": 5,
            "enabled": True,
            "meta": {"source": "ads"},
        }
    )
    incoming = {
        "email": 123,
        "count": True,
        "enabled": 1,
        "meta": ["ads"],
    }
    report = diff_payload(locked, incoming, source_id="hubspot")
    assert report.has_breaking_drift is True
    by_path = {issue.path: issue for issue in report.issues}
    assert by_path["$.email"].kind == DriftKind.TYPE_MISMATCH
    assert (by_path["$.email"].expected_type, by_path["$.email"].actual_type) == (
        "string",
        "integer",
    )
    assert by_path["$.count"].kind == DriftKind.TYPE_MISMATCH
    assert (by_path["$.count"].expected_type, by_path["$.count"].actual_type) == (
        "integer",
        "boolean",
    )
    assert by_path["$.enabled"].kind == DriftKind.TYPE_MISMATCH
    assert (by_path["$.enabled"].expected_type, by_path["$.enabled"].actual_type) == (
        "boolean",
        "integer",
    )
    assert by_path["$.meta"].kind == DriftKind.TYPE_MISMATCH
    assert (by_path["$.meta"].expected_type, by_path["$.meta"].actual_type) == (
        "object",
        "array",
    )


def test_integer_receiving_float_is_breaking_type_mismatch() -> None:
    locked = infer_schema({"qty": 3})
    report = diff_payload(locked, {"qty": 3.5}, source_id="ghl")
    assert report.has_breaking_drift is True
    assert len(report.issues) == 1
    assert report.issues[0].path == "$.qty"
    assert report.issues[0].kind == DriftKind.TYPE_MISMATCH
    assert report.issues[0].expected_type == "integer"
    assert report.issues[0].actual_type == "number"


def test_unexpected_null_vs_nullable_field() -> None:
    locked = infer_schema({"email": "a@example.com", "optional": None})
    report = diff_payload(locked, {"email": None, "optional": None}, source_id="meta")
    assert report.has_breaking_drift is True
    assert len(report.issues) == 1
    assert report.issues[0].path == "$.email"
    assert report.issues[0].kind == DriftKind.UNEXPECTED_NULL
    assert report.issues[0].severity == DriftSeverity.BREAKING


def test_array_item_drift_and_merged_objects() -> None:
    locked = infer_schema(
        {
            "items": [
                {"sku": "A1", "price": 19.99, "discount": 2.0},
                {"sku": "B2", "price": 5.0},
            ]
        }
    )
    valid_report = diff_payload(
        locked,
        {"items": [{"sku": "C3", "price": 10}]},
        source_id="stripe",
    )
    assert valid_report.has_any_drift is False

    drift_report = diff_payload(
        locked,
        {"items": [{"sku": "C3", "price": "free"}]},
        source_id="stripe",
    )
    assert drift_report.has_breaking_drift is True
    assert drift_report.issues[0].path == "$.items[0].price"
    assert drift_report.issues[0].kind == DriftKind.TYPE_MISMATCH


def test_array_mixed_primitive_types_merged_cleanly() -> None:
    locked = infer_schema({"values": ["ok", 1, None]})
    clean = diff_payload(locked, {"values": [42, None, "done"]})
    assert clean.has_any_drift is False

    bad = diff_payload(locked, {"values": [True]})
    assert bad.has_breaking_drift is True
    assert bad.issues[0].path == "$.values[0]"
    assert bad.issues[0].kind == DriftKind.TYPE_MISMATCH


def test_added_field_is_non_breaking() -> None:
    locked = infer_schema({"id": 1, "email": "a@example.com"})
    report = diff_payload(locked, {"id": 2, "email": "b@example.com", "utm_source": "fb"})
    assert report.has_breaking_drift is False
    assert report.has_any_drift is True
    assert len(report.issues) == 1
    assert report.issues[0].path == "$.utm_source"
    assert report.issues[0].kind == DriftKind.ADDED_FIELD
    assert report.issues[0].severity == DriftSeverity.NON_BREAKING
    assert report.issues[0].actual_type == "string"


def test_depth_limit_exceeded_raises_on_infer_and_diff() -> None:
    deep: dict[str, object] = {"leaf": 1}
    for _ in range(MAX_SCHEMA_DEPTH + 1):
        deep = {"next": deep}

    with pytest.raises(SchemaDepthExceededError):
        infer_schema(deep)

    shallow_schema = infer_schema({"next": {}})
    with pytest.raises(SchemaDepthExceededError):
        diff_payload(shallow_schema, deep)


def test_diff_payload_executes_under_5ms() -> None:
    payload = {
        "event_id": "evt_12345",
        "lead": {
            "id": 99,
            "email": "buyer@example.com",
            "phone": "+15550199",
            "score": 88.5,
            "verified": True,
        },
        "items": [{"sku": f"SKU-{i}", "price": 10.5 + i, "qty": i + 1} for i in range(10)],
    }
    locked = infer_schema(payload)
    # Warm up and run diff measurement.
    _ = diff_payload(locked, payload, source_id="bench")
    report = diff_payload(locked, payload, source_id="bench")
    assert report.has_any_drift is False
    assert report.evaluated_ms < 5.0
