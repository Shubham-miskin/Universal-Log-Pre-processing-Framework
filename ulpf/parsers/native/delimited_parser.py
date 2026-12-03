"""Conservative parser for previously unknown delimited records."""
from __future__ import annotations

import csv

from ulpf.parsers.context import ParseContext


def _delimiter(raw_line: str) -> str | None:
    if "\t" in raw_line:
        return "\t"
    if raw_line.count(",") >= 2:
        return ","
    if raw_line.count("|") >= 2:
        return "|"
    return None


def _has_structural_shape(line: str, delimiter: str) -> bool:
    values = next(csv.reader([line], delimiter=delimiter))
    if len(values) < 2 or any(not value.strip() for value in values):
        return False
    if len(values) == 2 and not _looks_like_header(values):
        return False
    if delimiter == ",":
        first_delimiter = line.find(delimiter)
        if first_delimiter < 0 or first_delimiter > len(line) * 0.35:
            return False
        if max(len(value) for value in values) > len(line) * 0.7:
            return False
    return True


def detect_delimited(raw_line: str, context: ParseContext | None = None) -> float:
    line = raw_line.strip()
    delimiter = context.delimiter if context and context.format == "delimited" else _delimiter(line)
    if delimiter is None:
        return 0.0
    if context and context.format == "delimited" and context.fields:
        try:
            values = next(csv.reader([line], delimiter=delimiter))
        except csv.Error:
            return 0.0
        return 0.9 if len(values) == len(context.fields) else 0.0
    try:
        return 0.72 if _has_structural_shape(line, delimiter) else 0.0
    except csv.Error:
        return 0.0


def _looks_like_header(values: list[str]) -> bool:
    return bool(values) and all(
        value.strip() and not any(character.isdigit() for character in value)
        for value in values
    ) and any("_" in value or "." in value for value in values)


def parse_delimited(raw_line: str, event_id: str, context: ParseContext) -> dict:
    line = raw_line.rstrip("\r\n")
    if not line:
        raise ValueError("Empty delimited line")
    delimiter = context.delimiter or _delimiter(line)
    if delimiter is None:
        raise ValueError("Unable to determine delimited format")
    values = next(csv.reader([line], delimiter=delimiter))

    if not context.fields and _looks_like_header(values):
        context.fields = [value.strip() for value in values]
        context.delimiter = delimiter
        context.format = "delimited"
        return {
            "bronze_id": event_id,
            "format": "delimited",
            "parser_name": "delimited",
            "parser_confidence": 0.82,
            "quality_status": "control",
            "record_type": "control",
            "fields": {"header": context.fields},
        }

    context.delimiter = delimiter
    context.format = "delimited"
    names = context.fields or [f"column_{index}" for index in range(len(values))]
    if len(values) != len(names):
        raise ValueError(f"Delimited record has {len(values)} columns; expected {len(names)}")
    return {
        "bronze_id": event_id,
        "format": "delimited",
        "parser_name": "delimited",
        "parser_confidence": 0.8 if context.fields else 0.72,
        "fields": dict(zip(names, values)),
    }
