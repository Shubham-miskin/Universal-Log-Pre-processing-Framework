"""
JSON native parser.
JSON is already structured, so parsing is just json.loads plus flattening
nested keys into dot-notation (user.name) for easy mapping in normalization.
"""
import json


def _flatten(data: dict, parent_key: str = "") -> dict:
    """Turn {"user": {"name": "admin"}} into {"user.name": "admin"}."""
    flat = {}
    for key, value in data.items():
        new_key = f"{parent_key}.{key}" if parent_key else key
        if isinstance(value, dict):
            flat.update(_flatten(value, new_key))  # recurse into nested objects
        else:
            flat[new_key] = value
    return flat


def parse_json(raw_line: str, bronze_id: str) -> dict:
    """
    Parse a raw JSON log line into a structured record.
    Raises ValueError on malformed input so the pipeline can route it to quarantine.
    """
    try:
        data = json.loads(raw_line.strip())
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")

    # A log event must be a JSON object, not a list or bare value
    if not isinstance(data, dict):
        raise ValueError("JSON log must be an object")

    return {
        "bronze_id": bronze_id,
        "format": "json",
        "fields": _flatten(data),
    }

