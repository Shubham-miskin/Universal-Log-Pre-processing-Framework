"""
Pipeline runner: raw line -> Bronze -> classify -> parse -> normalize -> Silver.
A failure at any stage goes to quarantine with the stage and reason.
"""
from ulpf.bronze.writer import write_bronze_event
from ulpf.classifier.format_detector import classify
from ulpf.normalize.mapper import normalize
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


def _quarantine(bronze_id: str, raw_line: str, fmt: str, stage: str, reason: str) -> dict:
    """Save a failed event to quarantine and build the result for the caller."""
    write_quarantine_event(bronze_id, raw_line, stage, reason)
    return {"status": "quarantined", "format": fmt, "stage": stage, "reason": reason}


def process_line(
    raw_line: str,
    source_name: str,
    forced_format: str | None = None,
    mapping_name: str | None = None,
) -> dict:
    """
    Run one raw log line through the pipeline.
    forced_format: skip the classifier when a source's config declares its format.
    mapping_name: which YAML mapping to use (defaults to the format's own mapping).
    """
    # 1. Bronze first: the raw event is saved before anything can go wrong
    bronze_id = write_bronze_event(raw_line, source_name)["bronze_id"]

    # 2. Decide the format
    fmt = forced_format or classify(raw_line)["format"]

    # 3. Parse
    try:
        parsed = PARSERS.get(fmt, parse_drain3)(raw_line, bronze_id)
        if parsed.get("syslog_variant") == "unrecognized":
            raise ValueError("Syslog line matched neither RFC 5424 nor RFC 3164")
    except Exception as e:
        return _quarantine(bronze_id, raw_line, fmt, "parser", str(e))

    # 4. Normalize (a missing mapping file or an invalid value fails here)
    try:
        event = normalize(parsed, source_name, mapping_name)
    except Exception as e:
        return _quarantine(bronze_id, raw_line, fmt, "normalizer", str(e))

    # 5. Silver
    write_silver_event(event)
    return {"status": "normalized", "format": fmt, "event": event}


if __name__ == "__main__":
    # (line, extra options for process_line)
    samples = [
        ('CEF:0|Cisco|ASA|9.1|401|Firewall deny|5|src=10.0.0.5 dst=8.8.8.8', {}),
        ('LEEF:2.0|Juniper|Firewall|1.0|401|src=10.0.0.5\tdst=8.8.8.8', {}),
        ('{"event": "login_failed", "user": {"name": "admin"}, "ip": "10.0.0.5"}', {"mapping_name": "json_app_auth"}),
        ('<134>1 2026-09-20T14:32:07Z fw01 sshd 4521 ID47 Failed password for root', {}),
        ('<LogEntry><Event>oops</LogEntry>', {}),                 # bad XML -> quarantine (parser)
        ('Disk usage at 91 percent on node7', {}),                # unknown -> Drain3 -> normalized
        ('2026-09-20,fw01,login_failed,10.0.0.5', {"forced_format": "csv", "mapping_name": "csv_firewall"}),
        ('{"temperature": 41}', {}),                              # valid JSON, no mapping -> quarantine (normalizer)
    ]
    for line, options in samples:
        r = process_line(line, source_name="test-source", **options)
        extra = f" ({r['stage']}: {r['reason'][:45]})" if r["status"] == "quarantined" else ""
        print(f"{r['status']:12} | {r['format']:8} | {line[:40]!r}{extra}")