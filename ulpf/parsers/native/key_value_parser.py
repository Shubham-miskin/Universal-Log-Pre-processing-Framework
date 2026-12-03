"""Parser for whitespace-separated key=value log records."""
from __future__ import annotations

import re
import shlex

from ulpf.parsers.context import ParseContext

KEY_VALUE_TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=")
PRIORITY_PREFIX = re.compile(r"^<\d{1,3}>\s*")


def detect_key_value(raw_line: str, context: ParseContext | None = None) -> float:
    line = PRIORITY_PREFIX.sub("", raw_line.strip())
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError:
        return 0.0
    assignments = sum(bool(KEY_VALUE_TOKEN.match(token)) for token in tokens)
    if assignments < 3 or not tokens or not KEY_VALUE_TOKEN.match(tokens[0]):
        return 0.0
    return 0.86 if assignments / len(tokens) >= 0.6 else 0.0


def _convert(key: str, value: str) -> object:
    if value == "-":
        return None
    if key.lower().endswith(("port", "policyid", "duration", "sentbyte", "rcvdbyte", "sentpkt", "rcvdpkt")):
        try:
            return int(value)
        except ValueError:
            return value
    return value


def parse_key_value(raw_line: str, event_id: str) -> dict:
    line = PRIORITY_PREFIX.sub("", raw_line.strip())
    if not line:
        raise ValueError("Empty key-value line")
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError as exc:
        raise ValueError(f"Invalid key-value quoting: {exc}") from exc

    fields: dict[str, object] = {}
    invalid: list[str] = []
    for token in tokens:
        if "=" not in token:
            invalid.append(token)
            continue
        key, value = token.split("=", 1)
        if not KEY_VALUE_TOKEN.match(token):
            invalid.append(token)
            continue
        fields[key] = _convert(key, value)
    if len(fields) < 3:
        raise ValueError("Key-value log must contain at least three assignments")
    return {
        "bronze_id": event_id,
        "format": "key_value",
        "parser_name": "key_value",
        "parser_confidence": 0.86,
        "fields": fields,
        "warnings": [f"ignored token: {token}" for token in invalid],
    }
