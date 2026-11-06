"""Stateful parser for Zeek tab-separated log files."""
from __future__ import annotations

from ulpf.parsers.context import ParseContext


def is_zeek_line(raw_line: str, context: ParseContext | None = None) -> bool:
    """Return whether a line is a Zeek control line or belongs to an active file."""
    stripped = raw_line.lstrip()
    return bool(
        context
        and context.format == "zeek"
        or stripped.startswith(("#open", "#close", "#fields", "#types", "#separator"))
    )


def _convert(value: str, field_name: str, field_type: str | None) -> object:
    if value == "-":
        return None
    if field_name == "ts":
        return value
    if field_type in {"count", "int", "port"}:
        return int(value)
    if field_type in {"double", "interval", "time"}:
        return float(value)
    return value


def parse_zeek(raw_line: str, event_id: str, context: ParseContext) -> dict:
    """Parse one Zeek control or data line and update the file context."""
    line = raw_line.rstrip("\r\n")
    if not line:
        raise ValueError("Empty Zeek line")

    if line.startswith("#"):
        parts = line.split("\t")
        directive = parts[0][1:]
        values = parts[1:]
        if directive == "fields":
            if not values:
                raise ValueError("Zeek #fields line has no field names")
            context.fields = values
        elif directive == "types":
            context.types = values
        context.format = "zeek"
        context.parser_name = "zeek"
        return {
            "bronze_id": event_id,
            "format": "zeek",
            "parser_name": "zeek",
            "parser_confidence": 0.99,
            "quality_status": "control",
            "record_type": "control",
            "fields": {"directive": directive, "values": values},
        }

    if not context.fields:
        raise ValueError("Zeek data line received before a #fields header")

    values = line.split("\t")
    if len(values) != len(context.fields):
        raise ValueError(
            f"Zeek data has {len(values)} columns; expected {len(context.fields)}"
        )

    typed = {
        name: _convert(value, name, context.types[index] if index < len(context.types) else None)
        for index, (name, value) in enumerate(zip(context.fields, values))
    }
    return {
        "bronze_id": event_id,
        "format": "zeek",
        "parser_name": "zeek_conn",
        "parser_confidence": 0.99,
        "fields": typed,
    }
