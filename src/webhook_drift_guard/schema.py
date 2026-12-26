"""Deterministic JSON schema inference and recursive drift diff engine."""

import json
import re
import time
from datetime import UTC, datetime
from typing import Any

from webhook_drift_guard.models import DriftIssue, DriftKind, DriftReport, DriftSeverity

MAX_SCHEMA_DEPTH = 32

_SIMPLE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")


class SchemaDepthExceededError(ValueError):
    """Raised when JSON payload or schema nesting exceeds max_depth."""


def _json_type(value: Any) -> str:
    """Return the canonical JSON type name for a Python value."""
    if value is None:
        return "null"
    # Check bool before int because bool is a subclass of int in Python.
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    raise TypeError(f"Unsupported JSON value type: {type(value).__name__}")


def _join_path(parent: str, key: str) -> str:
    if _SIMPLE_KEY_RE.fullmatch(key):
        return f"{parent}.{key}"
    return f"{parent}[{json.dumps(key)}]"


def _check_depth(value: Any, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise SchemaDepthExceededError(
            f"JSON nesting depth exceeded maximum allowed depth of {max_depth}."
        )
    if isinstance(value, dict):
        for child in value.values():
            _check_depth(child, depth + 1, max_depth)
    elif isinstance(value, list):
        for elem in value:
            _check_depth(elem, depth + 1, max_depth)


def _format_expected_type(descriptor: dict[str, Any] | None) -> str | None:
    if descriptor is None:
        return None
    dtype = descriptor.get("type")
    if dtype == "union":
        options = descriptor.get("any_of", [])
        return " | ".join(str(opt.get("type", "unknown")) for opt in options)
    return str(dtype) if dtype is not None else None


def _flatten_descriptors(descriptors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flattened: list[dict[str, Any]] = []
    for desc in descriptors:
        if desc.get("type") == "union":
            for opt in desc.get("any_of", []):
                entry = dict(opt)
                if desc.get("nullable"):
                    entry["nullable"] = True
                flattened.append(entry)
        else:
            flattened.append(desc)
    return flattened


def _merge_object_descriptors(
    descriptors: list[dict[str, Any]],
    nullable: bool,
) -> dict[str, Any]:
    all_keys: set[str] = set()
    required_sets: list[set[str]] = []
    per_key_descriptors: dict[str, list[dict[str, Any]]] = {}

    for desc in descriptors:
        props = desc.get("properties", {})
        all_keys.update(props.keys())
        required_sets.append(set(desc.get("required", [])))
        for key, prop_desc in props.items():
            per_key_descriptors.setdefault(key, []).append(prop_desc)

    sorted_keys = sorted(all_keys)
    common_required = sorted(set.intersection(*required_sets)) if required_sets else []
    merged_props = {key: _merge_descriptors(per_key_descriptors[key]) for key in sorted_keys}
    return {
        "type": "object",
        "nullable": nullable,
        "required": common_required,
        "properties": merged_props,
    }


def _merge_array_descriptors(
    descriptors: list[dict[str, Any]],
    nullable: bool,
) -> dict[str, Any]:
    item_descriptors = [desc["items"] for desc in descriptors if "items" in desc]
    result: dict[str, Any] = {"type": "array", "nullable": nullable}
    if item_descriptors:
        result["items"] = _merge_descriptors(item_descriptors)
    return result


def _merge_descriptors(descriptors: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge inferred element descriptors cleanly for arrays."""
    flat = _flatten_descriptors(descriptors)
    nullable = any(bool(d.get("nullable", False)) or d.get("type") == "null" for d in flat)
    non_null = [d for d in flat if d.get("type") != "null"]

    if not non_null:
        return {"type": "null", "nullable": True}

    grouped: dict[str, list[dict[str, Any]]] = {}
    for desc in non_null:
        dtype = str(desc["type"])
        grouped.setdefault(dtype, []).append(desc)

    # JSON numeric widening: integer + number collapses to number.
    if "integer" in grouped and "number" in grouped:
        grouped["number"].extend(grouped.pop("integer"))

    if len(grouped) == 1:
        single_type, group = next(iter(grouped.items()))
        if single_type == "object":
            return _merge_object_descriptors(group, nullable=nullable)
        if single_type == "array":
            return _merge_array_descriptors(group, nullable=nullable)
        return {"type": single_type, "nullable": nullable}

    merged_options: list[dict[str, Any]] = []
    for dtype in sorted(grouped.keys()):
        group = grouped[dtype]
        if dtype == "object":
            merged_options.append(_merge_object_descriptors(group, nullable=False))
        elif dtype == "array":
            merged_options.append(_merge_array_descriptors(group, nullable=False))
        else:
            merged_options.append({"type": dtype, "nullable": False})

    return {
        "type": "union",
        "nullable": nullable,
        "any_of": merged_options,
    }


def _infer_value(value: Any, depth: int, max_depth: int) -> dict[str, Any]:
    if depth > max_depth:
        raise SchemaDepthExceededError(
            f"JSON nesting depth exceeded maximum allowed depth of {max_depth}."
        )
    jtype = _json_type(value)
    if jtype == "null":
        return {"type": "null", "nullable": True}
    if jtype == "object":
        sorted_keys = sorted(value.keys())
        properties = {key: _infer_value(value[key], depth + 1, max_depth) for key in sorted_keys}
        return {
            "type": "object",
            "nullable": False,
            "required": sorted_keys,
            "properties": properties,
        }
    if jtype == "array":
        descriptor: dict[str, Any] = {"type": "array", "nullable": False}
        if value:
            elem_descriptors = [_infer_value(elem, depth + 1, max_depth) for elem in value]
            descriptor["items"] = _merge_descriptors(elem_descriptors)
        return descriptor
    return {"type": jtype, "nullable": False}


def infer_schema(
    payload: dict[str, Any],
    max_depth: int = MAX_SCHEMA_DEPTH,
) -> dict[str, Any]:
    """Deterministically infer a schema descriptor from a JSON object payload."""
    if not isinstance(payload, dict):
        raise TypeError("Root payload must be a JSON object.")
    return _infer_value(payload, depth=0, max_depth=max_depth)


def _types_compatible(expected_type: str | None, actual_type: str) -> bool:
    if expected_type == actual_type:
        return True
    # Allow integer where number (float) is expected, but not vice versa.
    return expected_type == "number" and actual_type == "integer"


def _diff_value(
    schema: dict[str, Any],
    value: Any,
    path: str,
    issues: list[DriftIssue],
    depth: int,
    max_depth: int,
) -> None:
    if depth > max_depth:
        raise SchemaDepthExceededError(
            f"JSON nesting depth exceeded maximum allowed depth of {max_depth}."
        )

    expected_type = schema.get("type")
    nullable = bool(schema.get("nullable", False))
    actual_type = _json_type(value)

    if actual_type == "null":
        if nullable or expected_type == "null":
            return
        formatted_expected = _format_expected_type(schema)
        issues.append(
            DriftIssue(
                path=path,
                kind=DriftKind.UNEXPECTED_NULL,
                severity=DriftSeverity.BREAKING,
                expected_type=formatted_expected,
                actual_type="null",
                message=f"Unexpected null at '{path}'; expected '{formatted_expected}'.",
            )
        )
        return

    if expected_type == "null":
        issues.append(
            DriftIssue(
                path=path,
                kind=DriftKind.TYPE_MISMATCH,
                severity=DriftSeverity.BREAKING,
                expected_type="null",
                actual_type=actual_type,
                message=f"Type mismatch at '{path}': expected 'null', got '{actual_type}'.",
            )
        )
        _check_depth(value, depth, max_depth)
        return

    if expected_type == "union":
        for branch in schema.get("any_of", []):
            if _types_compatible(branch.get("type"), actual_type):
                _diff_value(branch, value, path, issues, depth, max_depth)
                return
        formatted_expected = _format_expected_type(schema)
        issues.append(
            DriftIssue(
                path=path,
                kind=DriftKind.TYPE_MISMATCH,
                severity=DriftSeverity.BREAKING,
                expected_type=formatted_expected,
                actual_type=actual_type,
                message=(
                    f"Type mismatch at '{path}': expected '{formatted_expected}', "
                    f"got '{actual_type}'."
                ),
            )
        )
        _check_depth(value, depth, max_depth)
        return

    if not _types_compatible(expected_type, actual_type):
        issues.append(
            DriftIssue(
                path=path,
                kind=DriftKind.TYPE_MISMATCH,
                severity=DriftSeverity.BREAKING,
                expected_type=str(expected_type) if expected_type is not None else None,
                actual_type=actual_type,
                message=(
                    f"Type mismatch at '{path}': expected '{expected_type}', got '{actual_type}'."
                ),
            )
        )
        _check_depth(value, depth, max_depth)
        return

    if expected_type == "object":
        properties: dict[str, dict[str, Any]] = schema.get("properties", {})
        required: list[str] = schema.get("required", [])
        for key in required:
            if key not in value:
                child_path = _join_path(path, key)
                prop_schema = properties.get(key)
                issues.append(
                    DriftIssue(
                        path=child_path,
                        kind=DriftKind.MISSING_REQUIRED,
                        severity=DriftSeverity.BREAKING,
                        expected_type=_format_expected_type(prop_schema),
                        actual_type=None,
                        message=f"Missing required field '{child_path}'.",
                    )
                )
        for key in sorted(value.keys()):
            child_path = _join_path(path, key)
            if key in properties:
                _diff_value(properties[key], value[key], child_path, issues, depth + 1, max_depth)
            else:
                _check_depth(value[key], depth + 1, max_depth)
                added_type = _json_type(value[key])
                issues.append(
                    DriftIssue(
                        path=child_path,
                        kind=DriftKind.ADDED_FIELD,
                        severity=DriftSeverity.NON_BREAKING,
                        expected_type=None,
                        actual_type=added_type,
                        message=f"Added non-breaking field '{child_path}' of type '{added_type}'.",
                    )
                )
        return

    if expected_type == "array":
        items_schema = schema.get("items")
        if items_schema is None:
            for elem in value:
                _check_depth(elem, depth + 1, max_depth)
            return
        for idx, elem in enumerate(value):
            _diff_value(items_schema, elem, f"{path}[{idx}]", issues, depth + 1, max_depth)


def diff_payload(
    locked_schema: dict[str, Any],
    payload: dict[str, Any],
    source_id: str = "unknown",
    max_depth: int = MAX_SCHEMA_DEPTH,
) -> DriftReport:
    """Compare an incoming JSON object payload against a locked schema descriptor."""
    if not isinstance(payload, dict):
        raise TypeError("Root payload must be a JSON object.")
    start = time.perf_counter()
    issues: list[DriftIssue] = []
    _diff_value(locked_schema, payload, "$", issues, depth=0, max_depth=max_depth)
    evaluated_ms = (time.perf_counter() - start) * 1000.0
    has_breaking = any(issue.severity == DriftSeverity.BREAKING for issue in issues)
    return DriftReport(
        source_id=source_id,
        has_breaking_drift=has_breaking,
        has_any_drift=len(issues) > 0,
        issues=issues,
        evaluated_ms=evaluated_ms,
        timestamp=datetime.now(UTC),
    )
