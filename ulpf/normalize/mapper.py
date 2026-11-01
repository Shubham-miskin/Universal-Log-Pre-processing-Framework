"""
Mapper: copies a parsed record into the standard form (NormalizedEvent),
following the instructions in the source format's YAML mapping file.
"""
from pathlib import Path

import yaml

from ulpf.normalize.schema import NormalizedEvent

MAPPINGS_DIR = Path("ulpf/mappings")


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


def load_mapping(source_format: str) -> dict:
    """Read the YAML mapping file for a format. A missing file means no mapping exists yet."""
    path = MAPPINGS_DIR / f"{source_format}.yaml"
    if not path.exists():
        raise ValueError(f"No mapping file for format '{source_format}'")
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def normalize(parsed: dict, source_name: str, mapping_name: str | None = None) -> NormalizedEvent:
    """Convert one parsed record into a NormalizedEvent.
    mapping_name: which YAML file to use; defaults to the record's format."""
    fmt = parsed["format"]
    mapping = load_mapping(mapping_name or fmt)
    flat = _flatten(parsed)

    values = {}
    used = {"bronze_id", "format"}  # bookkeeping keys, not log data

    # Copy each mapped field across, if the log actually had it
    for schema_field, source_key in mapping["fields"].items():
        if source_key in flat:
            values[schema_field] = flat[source_key]
            used.add(source_key)

    # Convert severity using the table in the YAML file
    sev_key = mapping.get("severity_field")
    if sev_key and sev_key in flat:
        values["severity_id"] = mapping["severity_map"].get(str(flat[sev_key]), 0)
        used.add(sev_key)

    # Whatever we didn't use is kept, so no information is lost
    unmapped = {k: v for k, v in flat.items() if k not in used}

    return NormalizedEvent(
        bronze_id=parsed["bronze_id"],
        source_name=source_name,
        source_format=fmt,
        category=mapping.get("category", "other"),
        unmapped=unmapped,
        **values,
    )

