"""
Mapper: copies a parsed record into the standard form (NormalizedEvent),
following the instructions in the source format's YAML mapping file.
"""
from pathlib import Path

import yaml

from ulpf.normalize.schema import NormalizedEvent

MAPPINGS_DIR = Path("ulpf/mappings")

GENERIC_ALIASES = {
    "time": ("time", "timestamp", "eventtime", "ts", "date"),
    "src_ip": ("srcip", "src_ip", "sourceip", "source_ip", "id.orig_h"),
    "src_port": ("srcport", "src_port", "sourceport", "source_port", "id.orig_p"),
    "dst_ip": ("dstip", "dst_ip", "destinationip", "destination_ip", "id.resp_h"),
    "dst_port": ("dstport", "dst_port", "destinationport", "destination_port", "id.resp_p"),
    "protocol": ("proto", "protocol"),
    "action": ("action", "act"),
    "hostname": ("hostname", "host", "devname"),
    "user": ("user", "username", "suser"),
}

MAPPED_FIELDS = frozenset({
    "time",
    "activity",
    "severity_id",
    "action",
    "auth_outcome",
    "auth_method",
    "auth_service",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "user",
    "hostname",
    "device_vendor",
    "device_product",
    "dns_query_name",
    "dns_query_type",
    "dns_response_code",
    "windows_event",
})


def _flatten(data: dict, parent: str = "") -> dict:
    """Turn {"extensions": {"src": "1.1.1.1"}} into {"extensions.src": "1.1.1.1"}."""
    flat = {}
    for key, value in data.items():
        new_key = f"{parent}.{key}" if parent else key
        if isinstance(value, dict):
            flat.update(_flatten(value, new_key))
        else:
            flat[new_key] = value
    return flat


def _has_mapped_value(field: str, value: object) -> bool:
    if field not in MAPPED_FIELDS or value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return field != "severity_id" or value != 0


def _json_alias_value(schema_field: str, value):
    """Accept only values that safely fit the inferred common JSON field."""
    if schema_field in {"src_port", "dst_port"}:
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            port = value
        elif isinstance(value, str) and value.isdecimal():
            port = int(value)
        else:
            return None
        return port if 0 <= port <= 65535 else None
    if isinstance(value, str) and value.strip():
        return value
    return None


def _json_auth_outcome(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return {
        "success": "success",
        "successful": "success",
        "succeeded": "success",
        "failure": "failure",
        "failed": "failure",
    }.get(value.strip().casefold())


def load_mapping(source_format: str) -> dict:
    """Read the YAML mapping file for a format. A missing file means no mapping exists yet."""
    path = MAPPINGS_DIR / f"{source_format}.yaml"
    if not path.exists():
        raise ValueError(f"No mapping file for format '{source_format}'")
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def normalize(
    parsed: dict,
    source_name: str,
    mapping_name: str | None = None,
    raw_payload: str | None = None,
) -> NormalizedEvent:
    """Convert one parsed record into a NormalizedEvent.
    mapping_name: which YAML file to use; defaults to the record's format."""
    fmt = parsed["format"]
    mapping = load_mapping(mapping_name or fmt)
    flat = _flatten(parsed)

    values = {}
    used = {
        "bronze_id",
        "format",
        "parser_name",
        "parser_confidence",
        "warnings",
        "record_type",
        "syslog_variant",
        "fields",
    }

    # Copy each mapped field across, if the log actually had it
    for schema_field, source_key in mapping["fields"].items():
        if fmt == "json" and schema_field == "auth_outcome":
            if source_key in flat:
                outcome = _json_auth_outcome(flat[source_key])
                if outcome is not None:
                    values[schema_field] = outcome
                    used.add(source_key)
            continue
        if fmt == "json" and schema_field in {"auth_method", "auth_service"}:
            if source_key in flat and isinstance(flat[source_key], str):
                value = flat[source_key]
                if value.strip():
                    values[schema_field] = value
                    used.add(source_key)
            continue

        structured_value = parsed.get(source_key)
        if isinstance(structured_value, (dict, list)):
            values[schema_field] = structured_value
            used.add(source_key)
            used.update(
                key for key in flat
                if key == source_key
                or key.startswith(f"{source_key}.")
                or key.startswith(f"{source_key}[")
            )
        elif source_key in flat:
            values[schema_field] = flat[source_key]
            used.add(source_key)

    if fmt in {"key_value", "delimited", "json"}:
        flat_field_names = {
            key.removeprefix("fields.").lower(): key
            for key in flat
            if key.startswith("fields.")
        }
        for schema_field, aliases in GENERIC_ALIASES.items():
            if schema_field in values:
                continue
            for alias in aliases:
                source_key = flat_field_names.get(alias.lower())
                if source_key is not None and flat[source_key] is not None:
                    value = flat[source_key]
                    if fmt == "json":
                        value = _json_alias_value(schema_field, value)
                        if value is None:
                            continue
                    values[schema_field] = value
                    used.add(source_key)
                    break

    # Convert severity using the table in the YAML file
    sev_key = mapping.get("severity_field")
    if sev_key and sev_key in flat:
        values["severity_id"] = mapping["severity_map"].get(str(flat[sev_key]), 0)
        used.add(sev_key)

    # Whatever we didn't use is kept, so no information is lost
    unmapped = {k: v for k, v in flat.items() if k not in used}

    parser_confidence = parsed.get("parser_confidence")
    message = values.get("message")
    field_keys = [key for key in flat if key.startswith("fields.")]
    column_only = (
        fmt in {"delimited", "key_value"}
        and parsed.get("record_type", "event") != "control"
        and not values
        and field_keys
        and (
            fmt == "key_value"
            or all(key.startswith("fields.column_") for key in field_keys)
        )
    )
    if column_only:
        quality_status = "parsed_unmapped"
        if parser_confidence is not None:
            parser_confidence = min(parser_confidence, 0.4)
        message = raw_payload
    values.pop("message", None)
    if parsed.get("record_type", "event") == "control":
        processing_state = "parsed"
        quality_status = "control"
    elif any(_has_mapped_value(field, value) for field, value in values.items()):
        processing_state = "mapped"
        quality_status = "mapped"
    else:
        processing_state = "parsed_unmapped"
        quality_status = "parsed_unmapped"

    return NormalizedEvent(
        bronze_id=parsed["bronze_id"],
        source_name=source_name,
        source_format=fmt,
        raw_payload=raw_payload,
        parser_name=parsed.get("parser_name"),
        parser_confidence=parser_confidence,
        parser_evidence=parsed.get("parser_evidence"),
        processing_state=processing_state,
        quality_status=quality_status,
        warnings=parsed.get("warnings", []),
        record_type=parsed.get("record_type", "event"),
        category=mapping.get("category", "other"),
        message=message,
        unmapped=unmapped,
        **values,
    )
