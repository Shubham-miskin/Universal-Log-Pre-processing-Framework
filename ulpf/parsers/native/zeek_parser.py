"""Stateful parser for header-driven Zeek log files."""
from __future__ import annotations

import re

from ulpf.parsers.context import ParseContext

_DIRECTIVES = (
    "set_separator",
    "empty_field",
    "unset_field",
    "separator",
    "fields",
    "types",
    "path",
    "open",
    "close",
)
_COLLECTION_TYPE = re.compile(r"(?:set|vector)\[([^\]]+)\]")
_ESCAPED_VALUE = re.compile(r"\\x([0-9A-Fa-f]{2})|\\\\|\\t|\\n|\\r")


def is_zeek_line(raw_line: str, context: ParseContext | None = None) -> bool:
    """Return whether a line is a Zeek control line or belongs to an active file."""
    stripped = raw_line.lstrip()
    return bool(
        context
        and context.format == "zeek"
        or stripped.startswith(tuple(f"#{name}" for name in _DIRECTIVES))
    )


def _unescape(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        token = match.group()
        if token.startswith(r"\x"):
            return chr(int(match.group(1), 16))
        return {
            r"\\": "\\",
            r"\t": "\t",
            r"\n": "\n",
            r"\r": "\r",
        }[token]

    return _ESCAPED_VALUE.sub(replace, value)


def _convert_scalar(value: str, field_name: str, field_type: str | None) -> object:
    value = _unescape(value)
    if field_name == "ts":
        return value
    if field_type in {"count", "int", "port"}:
        return int(value)
    if field_type in {"double", "interval", "time"}:
        return float(value)
    if field_type == "bool":
        if value == "T":
            return True
        if value == "F":
            return False
        raise ValueError(f"Invalid Zeek boolean value for {field_name}: {value!r}")
    return value


def _convert(
    value: str,
    field_name: str,
    field_type: str | None,
    context: ParseContext,
) -> object:
    if value == context.zeek_unset_field:
        return None
    collection = _COLLECTION_TYPE.fullmatch(field_type or "")
    if value == context.zeek_empty_field or value == "":
        return [] if collection else ""
    if collection:
        element_type = collection.group(1)
        return [
            _convert_scalar(item, field_name, element_type)
            for item in value.split(context.zeek_set_separator)
        ]
    return _convert_scalar(value, field_name, field_type)


def _control_parts(line: str, context: ParseContext) -> tuple[str, str]:
    body = line[1:]
    for directive in _DIRECTIVES:
        if body == directive:
            return directive, ""
        for separator in (" ", context.zeek_separator):
            prefix = f"{directive}{separator}"
            if body.startswith(prefix):
                return directive, body[len(prefix):]
    directive, _, value = body.partition(context.zeek_separator)
    return directive, value


def parse_zeek(raw_line: str, event_id: str, context: ParseContext) -> dict:
    """Parse one Zeek control or data line and update the file context."""
    line = raw_line.rstrip("\r\n")
    if not line:
        raise ValueError("Empty Zeek line")

    if line.startswith("#"):
        directive, value = _control_parts(line, context)
        if directive == "fields":
            values = value.split(context.zeek_separator) if value else []
            if not values:
                raise ValueError("Zeek #fields line has no field names")
            context.fields = values
        elif directive == "types":
            values = value.split(context.zeek_separator) if value else []
            context.types = values
        elif directive == "separator":
            separator = _unescape(value.strip())
            if not separator:
                raise ValueError("Zeek #separator cannot be empty")
            context.zeek_separator = separator
            values = [separator]
        elif directive == "set_separator":
            context.zeek_set_separator = _unescape(value)
            values = [context.zeek_set_separator]
        elif directive == "empty_field":
            context.zeek_empty_field = _unescape(value)
            values = [context.zeek_empty_field]
        elif directive == "unset_field":
            context.zeek_unset_field = _unescape(value)
            values = [context.zeek_unset_field]
        else:
            values = value.split(context.zeek_separator) if value else []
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

    values = line.split(context.zeek_separator)
    if len(values) != len(context.fields):
        raise ValueError(
            f"Zeek data has {len(values)} columns; expected {len(context.fields)}"
        )

    typed = {
        name: _convert(
            value,
            name,
            context.types[index] if index < len(context.types) else None,
            context,
        )
        for index, (name, value) in enumerate(zip(context.fields, values))
    }
    return {
        "bronze_id": event_id,
        "format": "zeek",
        "parser_name": "zeek_conn",
        "parser_confidence": 0.99,
        "fields": typed,
    }
