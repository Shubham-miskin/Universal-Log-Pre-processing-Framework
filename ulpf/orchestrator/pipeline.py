"""Pipeline runner: raw line -> parse -> normalize -> enrich -> events.

A failure at any stage goes to quarantine with the stage and reason.
Per-source settings (format, mapping) come from ulpf/sources.yaml.
"""
import uuid

from ulpf.classifier.format_detector import classify
from ulpf.enrich.enricher import enrich
from ulpf.events.writer import write_event
from ulpf.normalize.mapper import normalize
from ulpf.orchestrator.sources import get_source_config
from ulpf.parsers.drain3_parser import parse_drain3
from ulpf.parsers.context import ParseContext
from ulpf.parsers.native.cef_parser import parse_cef
from ulpf.parsers.native.csv_parser import parse_csv
from ulpf.parsers.native.json_parser import parse_json
from ulpf.parsers.native.leef_parser import parse_leef
from ulpf.parsers.native.syslog_parser import parse_syslog
from ulpf.parsers.native.xml_parser import parse_xml
from ulpf.parsers.native.zeek_parser import is_zeek_line, parse_zeek
from ulpf.parsers.native.key_value_parser import parse_key_value
from ulpf.parsers.native.delimited_parser import parse_delimited
from ulpf.parsers.native.http_access_parser import parse_http_access
from ulpf.parsers.registry import best_candidate
from ulpf.quarantine.writer import write_quarantine_event

# Format name -> parser function. Anything not listed (i.e. "unknown") goes to Drain3.
PARSERS = {
    "cef": parse_cef,
    "leef": parse_leef,
    "json": parse_json,
    "syslog": parse_syslog,
    "csv": parse_csv,
    "xml": parse_xml,
    "http_access": parse_http_access,
}


def _failed(fmt: str, stage: str, reason: str, processing_state: str) -> dict:
    """Build the result for an event that failed at some stage."""
    return {
        "status": "quarantined",
        "quality_status": "quarantined",
        "processing_state": processing_state,
        "format": fmt,
        "stage": stage,
        "reason": reason,
    }


def process_record(
    bronze_id: str,
    raw_line: str,
    source_name: str,
    forced_format: str | None = None,
    mapping_name: str | None = None,
    context: ParseContext | None = None,
    event_writer=None,
) -> dict:
    """
    Run a raw event through classify -> parse -> normalize -> enrich -> events.
    On failure it returns a "quarantined" result but does NOT write to quarantine:
    process_line saves new failures, while reprocess avoids creating duplicates.
    Settings passed in directly override sources.yaml.
    """
    config = get_source_config(source_name)
    forced_format = forced_format or config.get("format")
    mapping_name = mapping_name or config.get("mapping")

    # 1. Decide the format (the source's declared format, else the classifier)
    zeek = forced_format == "zeek" or is_zeek_line(raw_line, context)
    detection = classify(raw_line) if forced_format is None and not zeek else None
    candidate = None if forced_format or zeek else best_candidate(raw_line, context)
    if candidate and detection["format"] not in {"unknown", "syslog"}:
        candidate = None
    fmt = "zeek" if zeek else (forced_format or (candidate.format if candidate else detection["format"]))
    confidence = (
        0.99 if zeek else
        (1.0 if forced_format else (candidate.detect(raw_line, context) if candidate else detection["confidence"]))
    )

    # 2. Parse (known formats use their own parser; unknown ones go to Drain3 with this source's settings)
    try:
        if fmt == "zeek":
            if context is None:
                raise ValueError("Zeek parsing requires a file parsing context")
            parsed = parse_zeek(raw_line, bronze_id, context)
        elif fmt == "key_value":
            parsed = parse_key_value(raw_line, bronze_id)
        elif fmt == "delimited":
            if context is None:
                raise ValueError("Delimited parsing requires a file parsing context")
            parsed = parse_delimited(raw_line, bronze_id, context)
        elif fmt in PARSERS:
            parsed = PARSERS[fmt](raw_line, bronze_id)
        else:
            parsed = parse_drain3(raw_line, bronze_id, source_name, config.get("header_regex"))
        parsed.setdefault("parser_name", f"{fmt}_native" if fmt != "unknown" else "drain3")
        parsed.setdefault("parser_confidence", confidence)
        if candidate:
            parsed.setdefault("parser_evidence", f"detected by {candidate.name} detector")
        if parsed.get("parser_name") == "drain3":
            parsed.setdefault("quality_status", "parsed_unmapped")
        if parsed.get("syslog_variant") == "unrecognized":
            raise ValueError("Syslog line matched neither RFC 5424 nor RFC 3164")
    except Exception as e:
        return _failed(fmt, "parser", str(e), "accepted")

    # 3. Normalize (a missing mapping file or an invalid value fails here)
    try:
        event = normalize(parsed, source_name, mapping_name, raw_line)
    except Exception as e:
        return _failed(fmt, "normalizer", str(e), "parsed")

    # 4. Enrich before writing, so only complete records reach events.
    try:
        gold_record = enrich(event)
    except Exception as e:
        return _failed(fmt, "enricher", str(e), event.processing_state)

    # 5. One lossless final record replaces separate Bronze, Silver, and Gold copies.
    (event_writer or write_event)(gold_record)
    return {
        "status": "normalized",
        "quality_status": event.quality_status,
        "processing_state": event.processing_state,
        "format": fmt,
        "parser_name": event.parser_name,
        "event": event,
    }


def process_line(
    raw_line: str,
    source_name: str,
    forced_format: str | None = None,
    mapping_name: str | None = None,
    context: ParseContext | None = None,
    event_writer=None,
) -> dict:
    """Process one raw line and write either events or quarantine."""
    bronze_id = str(uuid.uuid4())
    result = process_record(
        bronze_id,
        raw_line,
        source_name,
        forced_format,
        mapping_name,
        context,
        event_writer,
    )
    if result["status"] == "quarantined":
        write_quarantine_event(
            bronze_id,
            raw_line,
            result["stage"],
            result["reason"],
            source_name,
            result["processing_state"],
        )
    return result
