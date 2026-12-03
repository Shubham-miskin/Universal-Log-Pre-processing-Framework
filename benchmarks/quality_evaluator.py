"""Evaluate normalized fields against a small, labeled golden fixture set."""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from ulpf.orchestrator.pipeline import process_record
from ulpf.parsers.context import ParseContext

COMMON_FIELDS = frozenset({
    "time",
    "category",
    "activity",
    "severity_id",
    "action",
    "message",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "user",
    "hostname",
    "device_vendor",
    "device_product",
})
CONTROL_RECORD_TYPES = {"control"}
DEFAULT_FIXTURES = Path("tests/fixtures/quality/golden.jsonl")
DEFAULT_JSON_REPORT = Path("quality-reports/field_accuracy.json")
DEFAULT_MARKDOWN_REPORT = Path("quality-reports/field_accuracy.md")

SOURCE_SEMANTIC_REQUIREMENTS = {
    "linux_syslog": ("process",),
    "openssh": ("outcome", "username", "source_address"),
    "authentication_json": ("outcome", "username", "source_address"),
    "firewall_csv": ("disposition", "source_address"),
    "zeek_conn": (
        "originator_ip",
        "responder_ip",
        "transport_protocol",
    ),
    "dns_zeek": ("query_name", "query_type", "response_code"),
    "http_access": ("method", "request_uri", "status_code", "response_bytes"),
    "windows_event_xml": (
        "event_id",
        "provider",
        "computer",
        "event_data.*",
    ),
    "json_generic_invalid": (),
    "drain3_fallback": (),
}

SOURCE_FIELD_PROJECTIONS = {
    "linux_syslog": {"process": "activity"},
    "openssh": {
        "outcome": "auth_outcome",
        "username": "user",
        "source_address": "src_ip",
        "authentication_method": "auth_method",
        "service_name": "auth_service",
    },
    "authentication_json": {
        "outcome": "auth_outcome",
        "username": "user",
        "source_address": "src_ip",
        "authentication_method": "auth_method",
        "service_name": "auth_service",
    },
    "firewall_csv": {"disposition": "activity", "source_address": "src_ip"},
    "zeek_conn": {
        "originator_ip": "src_ip",
        "responder_ip": "dst_ip",
        "transport_protocol": "protocol",
    },
    "dns_zeek": {
        "query_name": "dns_query_name",
        "query_type": "dns_query_type",
        "response_code": "dns_response_code",
    },
    "http_access": {
        "method": "http_method",
        "request_uri": "http_request_uri",
        "status_code": "http_status_code",
        "response_bytes": "http_response_bytes",
        "protocol_version": "http_version",
        "referrer": "http_referrer",
        "user_agent": "http_user_agent",
    },
    "windows_event_xml": {
        "event_id": "windows_event.event_id",
        "provider": "windows_event.provider",
        "computer": "windows_event.computer",
        "event_data": "windows_event.event_data",
    },
}

SOURCE_FIELD_UNMAPPED_PATHS = {
    "authentication_json": {
        "outcome": "fields.outcome",
    },
    "dns_zeek": {
        "query_name": "fields.query",
        "query_type": "fields.qtype_name",
        "response_code": "fields.rcode_name",
    },
}

SOURCE_FIELD_NAMES = {
    "linux_syslog": {"process"},
    "openssh": {
        "outcome",
        "username",
        "source_address",
        "authentication_method",
        "service_name",
    },
    "authentication_json": {
        "outcome",
        "username",
        "source_address",
        "authentication_method",
        "service_name",
    },
    "firewall_csv": {"disposition", "source_address"},
    "zeek_conn": {"originator_ip", "responder_ip", "transport_protocol"},
    "dns_zeek": {"query_name", "query_type", "response_code"},
    "http_access": {
        "method",
        "request_uri",
        "status_code",
        "response_bytes",
        "protocol_version",
        "referrer",
        "user_agent",
    },
    "windows_event_xml": {"event_id", "provider", "computer"},
    "json_generic_invalid": set(),
    "drain3_fallback": set(),
}

SOURCE_FIELD_TYPES = {
    "linux_syslog": {"process": str},
    "openssh": {
        "outcome": str,
        "username": str,
        "source_address": str,
        "authentication_method": str,
        "service_name": str,
    },
    "authentication_json": {
        "outcome": str,
        "username": str,
        "source_address": str,
        "authentication_method": str,
        "service_name": str,
    },
    "firewall_csv": {"disposition": str, "source_address": str},
    "zeek_conn": {
        "originator_ip": str,
        "responder_ip": str,
        "transport_protocol": str,
    },
    "dns_zeek": {"query_name": str, "query_type": str, "response_code": str},
    "http_access": {
        "method": str,
        "request_uri": str,
        "status_code": int,
        "response_bytes": int,
        "protocol_version": str,
        "referrer": str,
        "user_agent": str,
    },
    "windows_event_xml": {
        "event_id": int,
        "provider": str,
        "computer": str,
    },
    "json_generic_invalid": {},
    "drain3_fallback": {},
}


def _exactly_equal(actual: object, expected: object) -> bool:
    return type(actual) is type(expected) and actual == expected


def _projected_source_value(actual_fields: dict, path: str | None):
    if path is None:
        return None
    value = actual_fields
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _source_projection(source_family: str, field: str) -> str | None:
    projections = SOURCE_FIELD_PROJECTIONS.get(source_family, {})
    projection = projections.get(field)
    if projection is None and field.startswith("event_data."):
        base = projections.get("event_data")
        if base is not None:
            projection = f"{base}.{field.split('.', 1)[1]}"
    return projection


def _validate_fixture(fixture: dict, line_number: int) -> None:
    required_keys = {
        "fixture_id",
        "source_family",
        "source_name",
        "raw",
        "expected_parser",
        "expected_fields",
        "expected_quality",
    }
    missing = required_keys - fixture.keys()
    if missing:
        raise ValueError(f"Fixture line {line_number} is missing: {sorted(missing)}")
    if not isinstance(fixture["expected_fields"], dict):
        raise ValueError(f"Fixture line {line_number}: expected_fields must be an object")
    valid_states = {
        "accepted",
        "parsed",
        "mapped",
        "semantically_validated",
        "parsed_unmapped",
    }
    if fixture["expected_quality"] not in valid_states:
        raise ValueError(f"Fixture line {line_number}: invalid expected_quality")
    if any(value is None for value in fixture["expected_fields"].values()):
        raise ValueError(
            f"Fixture line {line_number}: use expected_null_fields for expected nulls"
        )
    source_family = fixture["source_family"]
    if source_family not in SOURCE_FIELD_NAMES:
        raise ValueError(f"Fixture line {line_number}: unknown source_family {source_family!r}")
    for key in ("optional_fields", "expected_unmapped", "expected_source_fields",
                "optional_source_fields"):
        if key in fixture and not isinstance(fixture[key], dict):
            raise ValueError(f"Fixture line {line_number}: {key} must be an object")
    for key in (
        "expected_null_fields",
        "expected_null_source_fields",
        "unsupported_source_fields",
        "invalid_fields",
        "ignored_fields",
    ):
        if key in fixture and not isinstance(fixture[key], list):
            raise ValueError(f"Fixture line {line_number}: {key} must be an array")
    if not isinstance(fixture["fixture_id"], str) or not fixture["fixture_id"].strip():
        raise ValueError(f"Fixture line {line_number}: fixture_id must be a non-empty string")
    if not isinstance(fixture["raw"], str):
        raise ValueError(f"Fixture line {line_number}: raw must be a string")
    if not isinstance(fixture["expected_parser"], str) or not fixture["expected_parser"]:
        raise ValueError(f"Fixture line {line_number}: expected_parser must be a non-empty string")
    if "claim_semantic_validation" in fixture and not isinstance(
        fixture["claim_semantic_validation"], bool
    ):
        raise ValueError(
            f"Fixture line {line_number}: claim_semantic_validation must be boolean"
        )

    policy_groups = [
        set(fixture["expected_fields"]),
        set(fixture.get("optional_fields", {})),
        set(fixture.get("expected_null_fields", [])),
        set(fixture.get("invalid_fields", [])),
        set(fixture.get("ignored_fields", [])),
    ]
    for index, group in enumerate(policy_groups):
        if any(group & other for other in policy_groups[index + 1:]):
            raise ValueError(f"Fixture line {line_number}: field policies overlap")
    policies = set().union(*policy_groups)
    if not policies <= COMMON_FIELDS:
        raise ValueError(
            f"Fixture line {line_number}: unknown common fields "
            f"{sorted(policies - COMMON_FIELDS)}"
        )
    expected_source_fields = fixture.get("expected_source_fields", {})
    optional_source_fields = fixture.get("optional_source_fields", {})
    expected_null_source_fields = set(fixture.get("expected_null_source_fields", []))
    unsupported_source_fields = set(fixture.get("unsupported_source_fields", []))
    if expected_null_source_fields & (
        set(expected_source_fields) | set(optional_source_fields)
    ):
        raise ValueError(
            f"Fixture line {line_number}: source-field policies overlap"
        )
    if unsupported_source_fields & (
        set(expected_source_fields)
        | set(optional_source_fields)
        | expected_null_source_fields
    ):
        raise ValueError(
            f"Fixture line {line_number}: source-field policies overlap"
        )
    if set(expected_source_fields) & set(optional_source_fields):
        raise ValueError(
            f"Fixture line {line_number}: required and optional source-field policies overlap"
        )
    valid_source_fields = SOURCE_FIELD_NAMES[source_family]
    source_field_keys = (
        set(expected_source_fields)
        | set(optional_source_fields)
        | expected_null_source_fields
        | unsupported_source_fields
    )
    invalid_source_fields = source_field_keys - valid_source_fields
    if source_family == "windows_event_xml":
        invalid_source_fields = {
            field for field in invalid_source_fields
            if not re.fullmatch(r"event_data\.[A-Za-z][A-Za-z0-9_]*", field)
        }
    if invalid_source_fields:
        raise ValueError(
            f"Fixture line {line_number}: invalid source-specific fields for "
            f"{source_family}: {sorted(invalid_source_fields)}"
        )
    for field, value in {
        **expected_source_fields,
        **optional_source_fields,
    }.items():
        if value is None:
            raise ValueError(
                f"Fixture line {line_number}: source field {field} cannot expect null"
            )
        expected_type = SOURCE_FIELD_TYPES[source_family].get(field)
        if (
            source_family == "windows_event_xml"
            and field.startswith("event_data.")
        ):
            expected_type = str
        if expected_type is not None and type(value) is not expected_type:
            raise ValueError(
                f"Fixture line {line_number}: source field {field} must have "
                f"type {expected_type.__name__}"
            )
    if fixture.get("claim_semantic_validation", False):
        requirements = _semantic_requirements(fixture)
        if not requirements:
            raise ValueError(
                f"Fixture line {line_number}: {source_family} has no semantic requirements"
            )
        if not set(requirements) <= set(expected_source_fields):
            raise ValueError(
                f"Fixture line {line_number}: semantic claim is missing required "
                f"source-specific assertions {sorted(set(requirements) - set(expected_source_fields))}"
            )
    if any(value is None for value in fixture.get("optional_fields", {}).values()):
        raise ValueError(
            f"Fixture line {line_number}: optional fields require a concrete expected value"
        )


def load_fixtures(path: str | Path = DEFAULT_FIXTURES) -> list[dict]:
    fixtures = []
    seen_ids = set()
    with open(path, encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                fixture = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"Invalid JSON on fixture line {line_number}: {error}") from error
            if not isinstance(fixture, dict):
                raise ValueError(f"Fixture line {line_number} must be a JSON object")
            _validate_fixture(fixture, line_number)
            if fixture["fixture_id"] in seen_ids:
                raise ValueError(f"Duplicate fixture_id on line {line_number}")
            seen_ids.add(fixture["fixture_id"])
            fixtures.append(fixture)
    if not fixtures:
        raise ValueError("The quality fixture file contains no records")
    return fixtures


def _score_fields(fixture: dict, actual: dict) -> dict:
    expected_fields = fixture["expected_fields"]
    optional_fields = fixture.get("optional_fields", {})
    expected_null_fields = set(fixture.get("expected_null_fields", []))
    invalid_fields = set(fixture.get("invalid_fields", []))
    ignored_fields = set(fixture.get("ignored_fields", []))
    managed_fields = (
        set(expected_fields)
        | set(optional_fields)
        | expected_null_fields
        | invalid_fields
        | ignored_fields
    )
    required_tp = 0
    required_fp = 0
    required_fn = 0
    optional_tp = 0
    optional_fp = 0
    optional_present = 0
    required_present = 0
    required_total = len(expected_fields)
    required_exact = 0
    field_results = {}

    for field, expected in expected_fields.items():
        value = actual.get(field)
        if value is not None:
            required_present += 1
        if value is None:
            required_fn += 1
            field_results[field] = "missing"
        elif _exactly_equal(value, expected):
            required_tp += 1
            required_exact += 1
            field_results[field] = "match"
        else:
            required_fp += 1
            required_fn += 1
            field_results[field] = "wrong_value_or_type"

    for field, expected in optional_fields.items():
        value = actual.get(field)
        if value is None:
            field_results[field] = "optional_missing"
        elif _exactly_equal(value, expected):
            optional_present += 1
            optional_tp += 1
            field_results[field] = "optional_match"
        else:
            optional_present += 1
            optional_fp += 1
            field_results[field] = "optional_wrong_value_or_type"

    for field in expected_null_fields:
        if actual.get(field) is not None:
            required_fp += 1
            field_results[field] = "expected_null_but_present"
        else:
            field_results[field] = "null_or_missing"

    for field in invalid_fields:
        if actual.get(field) is not None:
            required_fp += 1
            field_results[field] = "invalid_value_was_mapped"
        else:
            field_results[field] = "invalid_value_not_mapped"

    for field, value in actual.items():
        if (
            field in COMMON_FIELDS
            and field not in managed_fields
            and value is not None
        ):
            required_fp += 1
            field_results[field] = "unexpected_field"

    return {
        "tp": required_tp,
        "fp": required_fp,
        "fn": required_fn,
        "required_fields_present": required_present,
        "required_fields_total": required_total,
        "required_fields_exact": required_exact,
        "optional_tp": optional_tp,
        "optional_fp": optional_fp,
        "optional_present": optional_present,
        "optional_total": len(optional_fields),
        "field_results": field_results,
    }


def _score_source_fields(
    fixture: dict,
    source_family: str,
    actual_fields: dict,
    actual_unmapped: dict,
    explicit_fields: set[str] | None = None,
) -> dict:
    expected = fixture.get("expected_source_fields", {})
    optional = fixture.get("optional_source_fields", {})
    expected_null = set(fixture.get("expected_null_source_fields", []))
    unsupported = set(fixture.get("unsupported_source_fields", []))
    explicit_fields = explicit_fields or set()
    unmapped_paths = SOURCE_FIELD_UNMAPPED_PATHS.get(source_family, {})
    result = {}
    counts = Counter()

    for field, expected_value in expected.items():
        normalized_field = _source_projection(source_family, field)
        actual_value = _projected_source_value(actual_fields, normalized_field)
        retained_path = unmapped_paths.get(field)
        retained_only = (
            actual_value is None
            and retained_path in actual_unmapped
            and _exactly_equal(actual_unmapped[retained_path], expected_value)
        )
        if actual_value is None:
            counts["fn"] += 1
            result[field] = (
                "retained_unmapped_not_extracted" if retained_only else "missing"
            )
        elif _exactly_equal(actual_value, expected_value):
            counts["tp"] += 1
            result[field] = "match"
        else:
            counts["fp"] += 1
            counts["fn"] += 1
            result[field] = "wrong_value_or_type"

    for field, expected_value in optional.items():
        normalized_field = _source_projection(source_family, field)
        actual_value = _projected_source_value(actual_fields, normalized_field)
        if actual_value is None:
            result[field] = "optional_missing"
        elif _exactly_equal(actual_value, expected_value):
            counts["optional_tp"] += 1
            counts["optional_present"] += 1
            result[field] = "optional_match"
        else:
            counts["optional_fp"] += 1
            counts["optional_present"] += 1
            result[field] = "optional_wrong_value_or_type"

    for field in expected_null:
        normalized_field = _source_projection(source_family, field)
        actual_value = _projected_source_value(actual_fields, normalized_field)
        projection_root = normalized_field.split(".", 1)[0] if normalized_field else None
        explicitly_projected = projection_root in explicit_fields
        is_required_semantic = field in SOURCE_SEMANTIC_REQUIREMENTS[source_family]
        if actual_value is None:
            if is_required_semantic:
                counts["fn"] += 1
                result[field] = (
                    "required_expected_null"
                    if explicitly_projected else "required_missing"
                )
            else:
                result[field] = (
                    "expected_null" if explicitly_projected else "null_or_missing"
                )
        else:
            counts["fp"] += 1
            if is_required_semantic:
                counts["fn"] += 1
            result[field] = "expected_null_but_present"

    for field in unsupported:
        normalized_field = _source_projection(source_family, field)
        actual_value = _projected_source_value(actual_fields, normalized_field)
        if actual_value is None:
            result[field] = "intentionally_unsupported"
        else:
            counts["fp"] += 1
            result[field] = "unsupported_field_was_mapped"

    required_null_fields = expected_null & set(
        SOURCE_SEMANTIC_REQUIREMENTS[source_family]
    )
    counts["required_fields_total"] = len(expected) + len(required_null_fields)
    counts["required_fields_present"] = sum(
        result[field] in {"match", "wrong_value_or_type"}
        for field in expected
    ) + sum(
        result[field] == "expected_null_but_present"
        for field in required_null_fields
    )
    counts["required_fields_exact"] = counts["tp"]
    counts["optional_total"] = len(optional)
    return {"counts": counts, "field_results": result}


def _semantic_validation_result(
    fixture: dict,
    passed: bool,
    source_field_results: dict,
    control_record: bool = False,
) -> dict:
    source_family = fixture["source_family"]
    requirements = _semantic_requirements(fixture)
    assertions = set(fixture.get("expected_source_fields", {})) | set(
        fixture.get("expected_null_source_fields", [])
    ) | set(fixture.get("unsupported_source_fields", []))
    missing_assertions = sorted(set(requirements) - set(assertions))
    missing_extractions = sorted(
        field for field in requirements
        if (
            source_field_results.get(field) != "match"
            and not (
                source_family == "http_access"
                and field == "response_bytes"
                and field in fixture.get("expected_null_source_fields", [])
                and source_field_results.get(field) == "required_expected_null"
            )
            or (
                fixture["source_family"] == "dns_zeek"
                and isinstance(
                    fixture.get("expected_source_fields", {}).get(field),
                    str,
                )
                and not fixture["expected_source_fields"][field].strip()
            )
        )
    )
    validated = bool(
        passed
        and not control_record
        and requirements
        and not missing_assertions
        and not missing_extractions
    )
    return {
        "validated": validated,
        "requirements": list(requirements),
        "missing_assertions": missing_assertions,
        "missing_extractions": missing_extractions,
    }


def _semantic_requirements(fixture: dict) -> tuple[str, ...]:
    requirements = SOURCE_SEMANTIC_REQUIREMENTS[fixture["source_family"]]
    if "event_data.*" not in requirements:
        return requirements
    named_event_data = tuple(
        sorted(
            field for field in fixture.get("expected_source_fields", {})
            if field.startswith("event_data.")
        )
    )
    if not named_event_data:
        return (*requirements[:-1], "event_data.*")
    return (*requirements[:-1], *named_event_data)


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def _summarize_counts(counts: dict, records: int, evaluated_records: int) -> dict:
    tp, fp, fn = counts.get("tp", 0), counts.get("fp", 0), counts.get("fn", 0)
    present = counts.get("required_fields_present", 0)
    total = counts.get("required_fields_total", 0)
    exact = counts.get("required_fields_exact", 0)
    optional_tp = counts.get("optional_tp", 0)
    optional_fp = counts.get("optional_fp", 0)
    optional_present = counts.get("optional_present", 0)
    optional_total = counts.get("optional_total", 0)
    return {
        "fixtures": records,
        "evaluated_records": evaluated_records,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "field_coverage": _ratio(present, total),
        "exact_field_value_accuracy": _ratio(exact, present),
        "optional_fields_present": optional_present,
        "optional_fields_total": optional_total,
        "optional_fields_exact": optional_tp,
        "optional_fields_incorrect": optional_fp,
        "optional_field_coverage": _ratio(optional_present, optional_total),
        "optional_field_accuracy": _ratio(optional_tp, optional_present),
    }


def evaluate_fixtures(fixtures: list[dict]) -> dict:
    contexts: dict[str, ParseContext] = {}
    source_common_counts: dict[str, Counter] = defaultdict(Counter)
    source_specific_counts: dict[str, Counter] = defaultdict(Counter)
    common_field_counts: dict[str, Counter] = defaultdict(Counter)
    common_optional_field_counts: dict[str, Counter] = defaultdict(Counter)
    source_field_counts: dict[str, dict[str, Counter]] = defaultdict(
        lambda: defaultdict(Counter)
    )
    source_optional_field_counts: dict[str, dict[str, Counter]] = defaultdict(
        lambda: defaultdict(Counter)
    )
    records = []
    common_aggregate = Counter()
    source_aggregate = Counter()
    pipeline_state_counts = Counter()
    evaluation_state_counts = Counter()
    semantic_validated = 0
    parser_matches = 0
    quality_matches = 0
    controls = 0
    raw_payloads_preserved = 0
    expected_unmapped_preserved = 0
    expected_unmapped_fixtures = 0

    for fixture in fixtures:
        source_name = fixture["source_name"]
        context = contexts.setdefault(
            source_name,
            ParseContext(source_name=source_name),
        )
        result = process_record(
            f"golden-{fixture['fixture_id']}",
            fixture["raw"],
            source_name,
            context=context,
            event_writer=lambda _record: None,
        )
        event = result.get("event")
        if event is None:
            actual_fields = {}
            actual_normalized_fields = {}
            explicit_fields = set()
            actual_parser = None
            actual_state = result.get("processing_state", "accepted")
            actual_record_type = None
            raw_matches = False
            actual_unmapped = {}
        else:
            event_data = event.model_dump(exclude_none=True)
            actual_normalized_fields = event_data
            explicit_fields = event.model_fields_set
            actual_fields = {
                field: event_data[field]
                for field in COMMON_FIELDS
                if field in event_data
            }
            actual_parser = event.parser_name
            actual_state = event.processing_state
            actual_record_type = event.record_type
            raw_matches = event.raw_payload == fixture["raw"]
            actual_unmapped = event.unmapped

        pipeline_state_counts[actual_state] += 1
        score = _score_fields(fixture, actual_fields)
        parser_match = actual_parser == fixture["expected_parser"]
        quality_match = actual_state == fixture["expected_quality"]
        record_type_match = (
            "expected_record_type" not in fixture
            or actual_record_type == fixture["expected_record_type"]
        )
        unmapped_match = all(
            key in actual_unmapped and _exactly_equal(actual_unmapped[key], value)
            for key, value in fixture.get("expected_unmapped", {}).items()
        )
        is_control = (
            actual_record_type in CONTROL_RECORD_TYPES
            or fixture.get("expected_record_type") in CONTROL_RECORD_TYPES
        )
        if is_control:
            controls += 1
        raw_payloads_preserved += raw_matches
        expected_unmapped_fixtures += bool(fixture.get("expected_unmapped"))
        expected_unmapped_preserved += bool(
            unmapped_match and fixture.get("expected_unmapped")
        )

        evaluated = not is_control
        if evaluated:
            source_score = _score_source_fields(
                fixture,
                fixture["source_family"],
                actual_normalized_fields,
                actual_unmapped,
                explicit_fields,
            )
            for name in (
                "tp",
                "fp",
                "fn",
                "required_fields_present",
                "required_fields_total",
                "required_fields_exact",
                "optional_tp",
                "optional_fp",
                "optional_present",
                "optional_total",
            ):
                common_aggregate[name] += score.get(name, 0)
                source_common_counts[fixture["source_family"]][name] += score.get(name, 0)
                source_aggregate[name] += source_score["counts"].get(name, 0)
                source_specific_counts[fixture["source_family"]][name] += (
                    source_score["counts"].get(name, 0)
                )
            for field, field_result in score["field_results"].items():
                if field_result.startswith("optional_"):
                    common_optional_field_counts[field][field_result] += 1
                else:
                    common_field_counts[field][field_result] += 1
                source_common_counts[fixture["source_family"]][
                    f"field:{field}:{field_result}"
                ] += 1
            for field, field_result in source_score["field_results"].items():
                if field_result.startswith("optional_"):
                    source_optional_field_counts[fixture["source_family"]][field][
                        field_result
                    ] += 1
                else:
                    source_field_counts[fixture["source_family"]][field][field_result] += 1
                source_specific_counts[fixture["source_family"]][
                    f"field:{field}:{field_result}"
                ] += 1
        else:
            source_score = {
                "counts": Counter(),
                "field_results": {},
            }

        missing_source_assertions = sorted(
            set(_semantic_requirements(fixture))
            - (
                set(fixture.get("expected_source_fields", {}))
                | set(fixture.get("expected_null_source_fields", []))
                | set(fixture.get("unsupported_source_fields", []))
            )
        )
        expected_null_source_fields = set(
            fixture.get("expected_null_source_fields", [])
        )
        expected_null_required_fields = (
            expected_null_source_fields
            & set(SOURCE_SEMANTIC_REQUIREMENTS[fixture["source_family"]])
        )
        expected_null_matches = {
            field
            for field in expected_null_required_fields
            if source_score["field_results"].get(field) == "required_expected_null"
        }
        expected_null_required_fn = len(expected_null_matches)
        passed = (
            result.get("status") == "normalized"
            and parser_match
            and quality_match
            and record_type_match
            and raw_matches
            and unmapped_match
            and score["fp"] == 0
            and score["fn"] == 0
            and score["optional_fp"] == 0
            and source_score["counts"].get("fp", 0) == 0
            and source_score["counts"].get("fn", 0) == expected_null_required_fn
            and source_score["counts"].get("optional_fp", 0) == 0
            and expected_null_matches == expected_null_required_fields
            and (is_control or not missing_source_assertions)
        )
        semantic_status = _semantic_validation_result(
            fixture,
            passed,
            source_score["field_results"],
            control_record=is_control,
        )
        is_semantically_validated = semantic_status["validated"]
        if is_semantically_validated:
            semantic_validated += 1
        evaluation_state = (
            "semantically_validated" if is_semantically_validated else actual_state
        )
        evaluation_state_counts[evaluation_state] += 1
        if parser_match:
            parser_matches += 1
        if quality_match:
            quality_matches += 1

        record = {
            "fixture_id": fixture["fixture_id"],
            "source_family": fixture["source_family"],
            "source_name": source_name,
            "expected_parser": fixture["expected_parser"],
            "actual_parser": actual_parser,
            "expected_quality": fixture["expected_quality"],
            "actual_quality": actual_state,
            "evaluation_state": evaluation_state,
            "parser_match": parser_match,
            "quality_match": quality_match,
            "raw_payload_preserved": raw_matches,
            "expected_unmapped_preserved": unmapped_match,
            "unmapped_fields_asserted": bool(fixture.get("expected_unmapped")),
            "field_metrics": {
                key: score[key]
                for key in (
                    "tp",
                    "fp",
                    "fn",
                    "required_fields_present",
                    "required_fields_total",
                    "required_fields_exact",
                    "optional_tp",
                    "optional_fp",
                    "optional_present",
                    "optional_total",
                )
            },
            "source_specific_field_metrics": dict(source_score["counts"]),
            "field_results": score["field_results"],
            "source_specific_field_results": source_score["field_results"],
            "semantic_requirements": semantic_status["requirements"],
            "semantic_missing_assertions": semantic_status["missing_assertions"],
            "semantic_missing_extractions": semantic_status["missing_extractions"],
            "control_record": is_control,
            "passed": passed,
            "semantically_validated": is_semantically_validated,
        }
        if result.get("status") == "quarantined":
            record["failure"] = {
                "stage": result.get("stage"),
                "reason": result.get("reason"),
            }
        records.append(record)

    evaluated_records = len(records) - controls
    per_source = {}
    for source_family in sorted({record["source_family"] for record in records}):
        family_records = [
            record for record in records
            if record["source_family"] == source_family
        ]
        evaluated_family_records = sum(
            not record["control_record"] for record in family_records
        )
        source_fields = {}
        for field in SOURCE_FIELD_NAMES[source_family]:
            source_fields[field] = _summarize_field_results(
                source_field_counts[source_family].get(field, Counter()),
            )
        source_optional_fields = {
            field: _summarize_optional_field_results(counts)
            for field, counts in sorted(source_optional_field_counts[source_family].items())
        }
        per_source[source_family] = {
            "fixtures": len(family_records),
            "evaluated_records": evaluated_family_records,
            "generic_common_fields": _summarize_counts(
                source_common_counts[source_family],
                len(family_records),
                evaluated_family_records,
            ),
            "source_specific_fields": _summarize_counts(
                source_specific_counts[source_family],
                len(family_records),
                evaluated_family_records,
            ),
            "source_field_results": source_fields,
            "source_optional_field_results": source_optional_fields,
            "parser_matches": sum(record["parser_match"] for record in family_records),
            "quality_matches": sum(record["quality_match"] for record in family_records),
            "semantically_validated": sum(
                record["semantically_validated"] for record in family_records
            ),
        }

    per_field = {
        "generic_common": {
            field: _summarize_field_results(counts)
            for field, counts in sorted(common_field_counts.items())
        },
        "generic_common_optional": {
            field: _summarize_optional_field_results(counts)
            for field, counts in sorted(common_optional_field_counts.items())
        },
        "source_specific": {
            source_family: {
                field: _summarize_field_results(counts)
                for field, counts in sorted(fields.items())
            }
            for source_family, fields in sorted(source_field_counts.items())
        },
        "source_specific_optional": {
            source_family: {
                field: _summarize_optional_field_results(counts)
                for field, counts in sorted(fields.items())
            }
            for source_family, fields in sorted(source_optional_field_counts.items())
        },
    }

    summary = _summarize_counts(common_aggregate, len(records), evaluated_records)
    summary.update({
        "parser_matches": parser_matches,
        "parser_identification_accuracy": _ratio(parser_matches, len(records)),
        "quality_matches": quality_matches,
        "semantically_validated": semantic_validated,
        "controls_excluded_from_field_metrics": controls,
        "failed_fixtures": sum(not record["passed"] for record in records),
        "raw_payloads_preserved": raw_payloads_preserved,
        "raw_payload_preservation_accuracy": _ratio(raw_payloads_preserved, len(records)),
        "expected_unmapped_preserved": expected_unmapped_preserved,
        "expected_unmapped_fixtures": expected_unmapped_fixtures,
        "expected_unmapped_preservation_accuracy": _ratio(
            expected_unmapped_preserved, expected_unmapped_fixtures
        ),
    })
    return {
        "report_version": "2.0",
        "fixture_count": len(records),
        "summary": summary,
        "generic_common_field_metrics": summary,
        "source_specific_field_metrics": _summarize_counts(
            source_aggregate, len(records), evaluated_records
        ),
        "semantic_requirements": {
            family: list(requirements)
            for family, requirements in SOURCE_SEMANTIC_REQUIREMENTS.items()
        },
        "per_source": per_source,
        "per_field": per_field,
        "pipeline_state_counts": {
            state: pipeline_state_counts[state]
            for state in (
                "accepted",
                "parsed",
                "mapped",
                "semantically_validated",
                "parsed_unmapped",
            )
        },
        "evaluation_state_counts": {
            state: evaluation_state_counts[state]
            for state in (
                "accepted",
                "parsed",
                "mapped",
                "semantically_validated",
                "parsed_unmapped",
            )
        },
        "records": records,
    }


def _summarize_field_results(
    field_counts: Counter,
) -> dict:
    tp = field_counts.get("match", 0)
    fp = field_counts.get("wrong_value_or_type", 0) + field_counts.get(
        "unexpected_field", 0
    ) + field_counts.get("expected_null_but_present", 0)
    fn = field_counts.get("missing", 0) + field_counts.get(
        "wrong_value_or_type", 0
    ) + field_counts.get("retained_unmapped_not_extracted", 0) + field_counts.get(
        "required_missing", 0
    ) + field_counts.get("required_expected_null", 0)
    present = (
        tp
        + field_counts.get("wrong_value_or_type", 0)
        + field_counts.get("expected_null_but_present", 0)
    )
    total = tp + field_counts.get("missing", 0) + field_counts.get(
        "wrong_value_or_type", 0
    ) + field_counts.get("required_missing", 0) + field_counts.get(
        "required_expected_null", 0
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "field_coverage": _ratio(present, total),
        "exact_field_value_accuracy": _ratio(tp, present),
    }


def _summarize_optional_field_results(field_counts: Counter) -> dict:
    tp = field_counts.get("optional_match", 0)
    fp = field_counts.get("optional_wrong_value_or_type", 0)
    present = tp + fp
    expected = present + field_counts.get("optional_missing", 0)
    return {
        "optional_fields_present": present,
        "optional_fields_total": expected,
        "optional_fields_exact": tp,
        "optional_fields_incorrect": fp,
        "optional_field_accuracy": _ratio(tp, present),
        "optional_field_coverage": _ratio(present, expected),
    }


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    generic = report["generic_common_field_metrics"]
    source_specific = report["source_specific_field_metrics"]
    lines = [
        "# Field-Level Quality Evaluation",
        "",
        f"Labeled fixtures: {report['fixture_count']}; field-evaluated records: "
        f"{summary['evaluated_records']}; controls excluded: "
        f"{summary['controls_excluded_from_field_metrics']}.",
        "",
        "Results describe these labeled samples only; they are not estimates "
        "of accuracy across all real-world logs.",
        "",
        "## Generic common-field required accuracy",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| TP / FP / FN | {generic['tp']} / {generic['fp']} / {generic['fn']} |",
        f"| Precision | {_display_ratio(generic['precision'])} |",
        f"| Recall | {_display_ratio(generic['recall'])} |",
        f"| Required-field coverage | {_display_ratio(generic['field_coverage'])} |",
        f"| Exact value accuracy among emitted required fields | "
        f"{_display_ratio(generic['exact_field_value_accuracy'])} |",
        "",
        "## Source-specific required accuracy",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| TP / FP / FN | {source_specific['tp']} / {source_specific['fp']} / "
        f"{source_specific['fn']} |",
        f"| Precision | {_display_ratio(source_specific['precision'])} |",
        f"| Recall | {_display_ratio(source_specific['recall'])} |",
        f"| Required-field coverage | {_display_ratio(source_specific['field_coverage'])} |",
        f"| Exact value accuracy among emitted required fields | "
        f"{_display_ratio(source_specific['exact_field_value_accuracy'])} |",
        "",
        "## Optional-field extraction (separate from required metrics)",
        "",
        "| Scope | Exact / present | Present / expected | Exact accuracy | Coverage | Incorrect |",
        "|---|---:|---:|---:|---:|---:|",
        f"| Generic common | {generic['optional_fields_exact']} / "
        f"{generic['optional_fields_present']} | {generic['optional_fields_present']} / "
        f"{generic['optional_fields_total']} | "
        f"{_display_ratio(generic['optional_field_accuracy'])} | "
        f"{_display_ratio(generic['optional_field_coverage'])} | "
        f"{generic['optional_fields_incorrect']} |",
        f"| Source-specific | {source_specific['optional_fields_exact']} / "
        f"{source_specific['optional_fields_present']} | "
        f"{source_specific['optional_fields_present']} / "
        f"{source_specific['optional_fields_total']} | "
        f"{_display_ratio(source_specific['optional_field_accuracy'])} | "
        f"{_display_ratio(source_specific['optional_field_coverage'])} | "
        f"{source_specific['optional_fields_incorrect']} |",
        "",
        "## Validation and preservation",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| Semantically validated fixtures | {summary['semantically_validated']} |",
        f"| Parser identification accuracy | {summary['parser_matches']} / "
        f"{report['fixture_count']} "
        f"({_display_ratio(summary['parser_identification_accuracy'])}) |",
        f"| Raw payload preservation | {summary['raw_payloads_preserved']} / "
        f"{report['fixture_count']} "
        f"({_display_ratio(summary['raw_payload_preservation_accuracy'])}) |",
        f"| Expected-unmapped fixtures preserved | "
        f"{summary['expected_unmapped_preserved']} / "
        f"{summary['expected_unmapped_fixtures']} "
        f"({_display_ratio(summary['expected_unmapped_preservation_accuracy'])}) |",
        f"| Failed fixtures | {summary['failed_fixtures']} / {report['fixture_count']} |",
        "",
        "## Processing states",
        "",
        "| State | Pipeline output | Evaluation result |",
        "|---|---:|---:|",
    ]
    for state in (
        "accepted",
        "parsed",
        "mapped",
        "semantically_validated",
        "parsed_unmapped",
    ):
        lines.append(
            f"| {state} | {report['pipeline_state_counts'][state]} | "
            f"{report['evaluation_state_counts'][state]} |"
        )
    lines.extend([
        "",
        "## Fixed semantic requirements by source family",
        "",
        "| Source family | Required source-specific assertions |",
        "|---|---|",
    ])
    for source_family, requirements in report["semantic_requirements"].items():
        requirement_text = ", ".join(requirements) if requirements else "none; cannot validate"
        if source_family == "windows_event_xml":
            requirement_text = (
                "event_id, provider, computer, and at least one named "
                "`event_data.<name>` field"
            )
        lines.append(f"| {source_family} | {requirement_text} |")
    lines.extend([
        "",
        "## Per source",
        "",
        "| Source family | Fixtures | Generic P/R/Coverage | Source-specific P/R/Coverage | Parser matches | Semantically validated |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for source, values in report["per_source"].items():
        common_metrics = values["generic_common_fields"]
        source_metrics = values["source_specific_fields"]
        lines.append(
            f"| {source} | {values['fixtures']} | "
            f"{_display_ratio(common_metrics['precision'])} / "
            f"{_display_ratio(common_metrics['recall'])} / "
            f"{_display_ratio(common_metrics['field_coverage'])} | "
            f"{_display_ratio(source_metrics['precision'])} / "
            f"{_display_ratio(source_metrics['recall'])} / "
            f"{_display_ratio(source_metrics['field_coverage'])} | "
            f"{values['parser_matches']} / {values['fixtures']} | "
            f"{values['semantically_validated']} |"
        )
    lines.extend([
        "",
        "## Per-field generic common accuracy",
        "",
        "| Field | TP | FP | FN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for field, values in report["per_field"]["generic_common"].items():
        lines.append(
            f"| {field} | {values['tp']} | {values['fp']} | {values['fn']} | "
            f"{_display_ratio(values['precision'])} | {_display_ratio(values['recall'])} |"
        )
    lines.extend([
        "",
        "## Per-field source-specific accuracy",
        "",
        "| Source family | Field | TP | FP | FN | Precision | Recall |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for source_family, fields in report["per_field"]["source_specific"].items():
        for field, values in fields.items():
            lines.append(
                f"| {source_family} | {field} | {values['tp']} | {values['fp']} | "
                f"{values['fn']} | {_display_ratio(values['precision'])} | "
                f"{_display_ratio(values['recall'])} |"
            )
    lines.extend([
        "",
        "## Per-field optional extraction",
        "",
        "| Scope | Field | Exact / present | Present / expected | Accuracy | Coverage | Incorrect |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for field, values in report["per_field"]["generic_common_optional"].items():
        lines.append(
            f"| Generic common | {field} | {values['optional_fields_exact']} / "
            f"{values['optional_fields_present']} | "
            f"{values['optional_fields_present']} / {values['optional_fields_total']} | "
            f"{_display_ratio(values['optional_field_accuracy'])} | "
            f"{_display_ratio(values['optional_field_coverage'])} | "
            f"{values['optional_fields_incorrect']} |"
        )
    for source_family, fields in report["per_field"]["source_specific_optional"].items():
        for field, values in fields.items():
            lines.append(
                f"| {source_family} | {field} | "
                f"{values['optional_fields_exact']} / {values['optional_fields_present']} | "
                f"{values['optional_fields_present']} / {values['optional_fields_total']} | "
                f"{_display_ratio(values['optional_field_accuracy'])} | "
                f"{_display_ratio(values['optional_field_coverage'])} | "
                f"{values['optional_fields_incorrect']} |"
            )
    lines.extend([
        "",
        "## Failed fixture details",
        "",
        "| Fixture | Source family | Parser match | Missing source assertions | Missing source extractions |",
        "|---|---|---|---|---|",
    ])
    for record in report["records"]:
        if record["passed"]:
            continue
        lines.append(
            f"| {record['fixture_id']} | {record['source_family']} | "
            f"{record['parser_match']} | "
            f"{', '.join(record['semantic_missing_assertions']) or 'none'} | "
            f"{', '.join(record['semantic_missing_extractions']) or 'none'} |"
        )
    lines.extend([
        "",
        "## Evaluation rules",
        "",
        "- Required precision = TP / (TP + FP); recall = TP / (TP + FN). A wrong "
        "required value or type contributes one FP and one FN.",
        "- Required coverage = non-null required outputs / required expectations. "
        "Exact-value accuracy = exact required matches / emitted required outputs.",
        "- Unexpected non-null common fields and expected-null/invalid-field "
        "violations count as false positives.",
        "- Optional fields are excluded from required metrics. Optional coverage "
        "= present optional outputs / optional expectations; optional exact "
        "accuracy = exact optional matches / present optional outputs. Missing "
        "optionals are not false negatives.",
        "- Source-specific metrics use the same formulas, but only fields "
        "projected into normalized fields count as extracted. Values retained "
        "only under `unmapped` are reported as not extracted.",
        "- Declared-null required fields remain false negatives in source "
        "precision/recall metrics. A fixture passes that assertion only when "
        "the normalized model explicitly projected the null. DNS still cannot "
        "semantically validate without a response code; HTTP response bytes "
        "may be semantically validated when the common-log `-` marker is "
        "explicitly projected as null.",
        "- `unsupported_source_fields` assert that an ambiguous or unsupported "
        "source value is not normalized. Such fields do not count as extraction "
        "false negatives; expected unmapped assertions independently verify "
        "preservation of unsupported source values.",
        "- Each source family has fixed semantic requirements. Validation also "
        "requires those source-specific assertions to be declared and exactly "
        "extracted, and all parser, generic-field, raw-payload, quality, and "
        "preservation checks to pass. Generic fields alone cannot validate a source.",
        "- Parser identification accuracy = correct expected parser / all "
        "fixtures. Raw payload preservation is reported independently as exact "
        "raw matches / all fixtures. Controls are excluded only from field metrics.",
        "- Results describe these hand-labeled fixtures only; they are not "
        "population-wide precision/recall estimates.",
        "",
    ])
    return "\n".join(lines)


def _display_ratio(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2%}"


def write_reports(report: dict, json_path: str | Path, markdown_path: str | Path) -> None:
    json_path = Path(json_path)
    markdown_path = Path(markdown_path)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_REPORT)
    parser.add_argument("--markdown-out", type=Path, default=DEFAULT_MARKDOWN_REPORT)
    args = parser.parse_args(argv)

    report = evaluate_fixtures(load_fixtures(args.fixtures))
    write_reports(report, args.json_out, args.markdown_out)
    print(render_markdown(report))
    print(f"JSON report: {args.json_out}")
    print(f"Markdown report: {args.markdown_out}")
    return 1 if report["summary"]["failed_fixtures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
