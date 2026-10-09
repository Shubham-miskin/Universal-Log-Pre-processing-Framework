"""
Pipeline runner: takes one raw log line through
Bronze -> classify -> parse (native or Drain3), and sends failures to quarantine.
Normalization, enrichment and the Silver/Gold writes get added after this.
"""
from ulpf.bronze.writer import write_bronze_event
from ulpf.classifier.format_detector import classify
from ulpf.parsers.drain3_parser import parse_drain3
from ulpf.parsers.native.cef_parser import parse_cef
from ulpf.parsers.native.csv_parser import parse_csv
from ulpf.parsers.native.json_parser import parse_json
from ulpf.parsers.native.leef_parser import parse_leef
from ulpf.parsers.native.syslog_parser import parse_syslog
from ulpf.parsers.native.xml_parser import parse_xml
from ulpf.quarantine.writer import write_quarantine_event

# Format name -> parser function. Anything not listed (i.e. "unknown") goes to Drain3.
PARSERS = {
    "cef": parse_cef,
    "leef": parse_leef,
    "json": parse_json,
    "syslog": parse_syslog,
    "csv": parse_csv,
    "xml": parse_xml,
}


def process_line(raw_line: str, source_name: str, forced_format: str | None = None) -> dict:
    """
    Run one raw log line through the pipeline and report what happened.
    forced_format: skip the classifier when a source's config already declares its format.
    """
    # 1. Bronze first: the raw event is saved before anything can go wrong
    bronze_id = write_bronze_event(raw_line, source_name)["bronze_id"]

    # 2. Decide the format (classifier, unless the source declares it)
    fmt = forced_format or classify(raw_line)["format"]

    # 3. Parse with the matching native parser, or Drain3 for unknown formats
    parser = PARSERS.get(fmt, parse_drain3)
    try:
        parsed = parser(raw_line, bronze_id)
        # A syslog line that matched neither RFC pattern counts as a failure
        if parsed.get("syslog_variant") == "unrecognized":
            raise ValueError("Syslog line matched neither RFC 5424 nor RFC 3164")
    except Exception as e:
        # Any failure goes to quarantine with its reason; the event is never dropped
        write_quarantine_event(bronze_id, raw_line, "parser", str(e))
        return {"status": "quarantined", "format": fmt, "bronze_id": bronze_id, "reason": str(e)}

    return {"status": "parsed", "format": fmt, "bronze_id": bronze_id, "record": parsed}

