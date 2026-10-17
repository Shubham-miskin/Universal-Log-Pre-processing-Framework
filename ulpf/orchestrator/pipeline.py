"""
Pipeline runner: raw line -> Bronze -> classify -> parse -> normalize -> enrich -> Silver + Gold.
A failure at any stage goes to quarantine with the stage and reason.
Per-source settings (format, mapping) come from ulpf/sources.yaml.
"""
from ulpf.bronze.writer import write_bronze_event
from ulpf.classifier.format_detector import classify
from ulpf.enrich.enricher import enrich
from ulpf.gold.writer import write_gold_record
from ulpf.normalize.mapper import normalize
from ulpf.orchestrator.sources import get_source_config
from ulpf.parsers.drain3_parser import parse_drain3
from ulpf.parsers.native.cef_parser import parse_cef
from ulpf.parsers.native.csv_parser import parse_csv
from ulpf.parsers.native.json_parser import parse_json
from ulpf.parsers.native.leef_parser import parse_leef
from ulpf.parsers.native.syslog_parser import parse_syslog
from ulpf.parsers.native.xml_parser import parse_xml
from ulpf.quarantine.writer import write_quarantine_event
from ulpf.silver.writer import write_silver_event

# Format name -> parser function. Anything not listed (i.e. "unknown") goes to Drain3.
PARSERS = {
    "cef": parse_cef,
    "leef": parse_leef,
    "json": parse_json,
    "syslog": parse_syslog,
    "csv": parse_csv,
    "xml": parse_xml,
}


def _quarantine(bronze_id: str, raw_line: str, source_name: str, fmt: str, stage: str, reason: str) -> dict:
    """Save a failed event to quarantine and build the result for the caller."""
    write_quarantine_event(bronze_id, raw_line, stage, reason, source_name)
    return {"status": "quarantined", "format": fmt, "stage": stage, "reason": reason}


def process_record(
    bronze_id: str,
    raw_line: str,
    source_name: str,
    forced_format: str | None = None,
    mapping_name: str | None = None,
) -> dict:
    """
    Run an event that is already stored in Bronze through
    classify -> parse -> normalize -> enrich -> Silver + Gold.
    Kept separate from process_line so the reprocess command can re-run an
    event without writing a second Bronze copy of it.
    Settings passed in directly override sources.yaml.
    """
    config = get_source_config(source_name)
    forced_format = forced_format or config.get("format")
    mapping_name = mapping_name or config.get("mapping")

    # 1. Decide the format (the source's declared format, else the classifier)
    fmt = forced_format or classify(raw_line)["format"]

    # 2. Parse
    try:
        parsed = PARSERS.get(fmt, parse_drain3)(raw_line, bronze_id)
        if parsed.get("syslog_variant") == "unrecognized":
            raise ValueError("Syslog line matched neither RFC 5424 nor RFC 3164")
    except Exception as e:
        return _quarantine(bronze_id, raw_line, source_name, fmt, "parser", str(e))

    # 3. Normalize (a missing mapping file or an invalid value fails here)
    try:
        event = normalize(parsed, source_name, mapping_name)
    except Exception as e:
        return _quarantine(bronze_id, raw_line, source_name, fmt, "normalizer", str(e))

    # 4. Enrich BEFORE writing anything, so Silver and Gold always hold the same events
    try:
        gold_record = enrich(event)
    except Exception as e:
        return _quarantine(bronze_id, raw_line, source_name, fmt, "enricher", str(e))

    # 5. Silver (normalized) and Gold (normalized + enrichment)
    write_silver_event(event)
    write_gold_record(gold_record)
    return {"status": "normalized", "format": fmt, "event": event}


def process_line(
    raw_line: str,
    source_name: str,
    forced_format: str | None = None,
    mapping_name: str | None = None,
) -> dict:
    """Save the raw line to Bronze first, then process it."""
    bronze_id = write_bronze_event(raw_line, source_name)["bronze_id"]
    return process_record(bronze_id, raw_line, source_name, forced_format, mapping_name)


if __name__ == "__main__":
    # (line, source name). Settings now come from sources.yaml, not from this test.
    samples = [
        ("CEF:0|Cisco|ASA|9.1|401|Firewall deny|5|src=10.0.0.5 dst=8.8.8.8", "edge-firewall"),
        ("LEEF:2.0|Juniper|Firewall|1.0|401|src=10.0.0.5\tdst=8.8.8.8", "vpn-gateway"),
        ('{"event": "login_failed", "user": {"name": "admin"}, "ip": "10.0.0.5"}', "auth-app"),
        ("<134>1 2026-09-20T14:32:07Z fw01 sshd 4521 ID47 Failed password for root", "linux-syslog"),
        ("<LogEntry><Event>oops</LogEntry>", "legacy-xml"),   # not in sources.yaml -> classifier -> bad XML
        ("Disk usage at 91 percent on node7", "misc-app"),     # not in sources.yaml -> classifier -> Drain3
        ("2026-09-20,fw01,login_failed,10.0.0.5", "csv-source"),
        ('{"temperature": 41}', "sensor-feed"),                # JSON source with no mapping yet -> quarantine
    ]
    for line, source in samples:
        r = process_line(line, source_name=source)
        extra = f" ({r['stage']}: {r['reason'][:45]})" if r["status"] == "quarantined" else ""
        print(f"{r['status']:12} | {r['format']:8} | {source:13} | {line[:30]!r}{extra}")