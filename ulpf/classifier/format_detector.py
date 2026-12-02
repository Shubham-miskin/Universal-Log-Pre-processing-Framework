"""
Format classifier: looks at a raw log string and decides which format
it's most likely in (Syslog, CEF, LEEF, JSON, CSV, XML), with a confidence score.
Low-confidence or no match falls back to 'unknown' for Drain3 to handle.
"""
import re
import json

# The set of formats we know how to detect and parse natively.
# Anything that doesn't confidently match one of these becomes "unknown" and gets routed to the Drain3 fallback parser instead.
KNOWN_FORMATS = ["syslog", "cef", "leef", "json", "csv", "xml"]


def _check_cef(raw_line: str) -> float:
    
    # CEF always starts with 'CEF:<version>|' — a very distinctive marker.
    if re.match(r"^(?:<\d{1,3}>\s*)?CEF:\d+\|", raw_line.strip()):
        return 0.98
    return 0.0

def _check_leef(raw_line: str) -> float:

    # LEEF always starts with 'LEEF:<version>|' — same distinctive-marker idea as CEF.
    if re.match(r"^LEEF:\d+(\.\d+)?\|", raw_line.strip()):
        return 0.98
    return 0.0

def _check_json(raw_line: str) -> float:
    # Rather than guessing from a marker, we just try to parse it — if it parses successfully as an object, it's JSON.
    stripped = raw_line.strip()
    if not stripped.startswith("{"):
        return 0.0
    try:
        json.loads(stripped)
        return 0.95
    except json.JSONDecodeError:
        return 0.0

def _check_syslog(raw_line: str) -> float:

    # RFC 5424 messages start with '<PRIORITY>VERSION ' — e.g. '<134>1 2026-09-20T...' Older BSD-style syslog (RFC 3164) skips the version number, so we accept both.
    if re.match(r"^<\d{1,3}>\d?\s?\w", raw_line.strip()):
        return 0.85
    if re.match(
        r"^(?:<\d{1,3}>\s*)?\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
        r"\s+\S+\s+[^:]+:\s",
        raw_line.strip(),
    ):
        return 0.8
    return 0.0

def _check_csv(raw_line: str) -> float:
    # CSV has no fixed marker, so we use a heuristic: at least one comma,a plausible number of fields, and no signs of being another known format.
    stripped = raw_line.strip()
    comma_count = stripped.count(",")
    if comma_count < 1:
        return 0.0
    if stripped.startswith("{") or stripped.startswith("<"):
        return 0.0  # looks more like JSON or Syslog/XML, not CSV
    return 0.5

def _check_xml(raw_line: str) -> float:
    # XML starts with a tag: '<tagname ...>' or an XML declaration '<?xml ...?>'.
    stripped = raw_line.strip()
    if re.match(r"^<\?xml", stripped) or re.match(r"^<[a-zA-Z][\w:-]*[\s>]", stripped):
        return 0.9
    return 0.0


CONFIDENCE_THRESHOLD = 0.6
# This function returns. A dict like {"format": "cef", "confidence": 0.98, "scores": {...}} If nothing scores above CONFIDENCE_THRESHOLD, format is "unknown".
def classify(raw_line: str) -> dict:
    
    # Map each format name to the checker function that detects it
    checkers = {
        "cef": _check_cef,
        "leef": _check_leef,
        "json": _check_json,
        "syslog": _check_syslog,
        "csv": _check_csv,
        "xml": _check_xml,
    }

    # Run every checker and collect its score
    scores = {fmt: checker(raw_line) for fmt, checker in checkers.items()}

    # Pick the format with the highest score
    best_format = max(scores, key=scores.get)
    best_score = scores[best_format]

    if best_score < CONFIDENCE_THRESHOLD:
        return {"format": "unknown", "confidence": best_score, "scores": scores}

    return {"format": best_format, "confidence": best_score, "scores": scores}

if __name__ == "__main__":
    # A handful of realistic sample lines, one per format, to sanity-check the classifier
    samples = {
        "cef": 'CEF:0|Cisco|ASA|9.1|401|Firewall deny|5|src=10.0.0.5 dst=8.8.8.8',
        "leef": 'LEEF:2.0|Juniper|Firewall|1.0|401|src=10.0.0.5\tdst=8.8.8.8',
        "json": '{"event": "login_failed", "user": "admin", "ip": "10.0.0.5"}',
        "syslog": '<134>1 2026-09-20T14:32:07Z fw01 sshd - - - Failed password for root',
        "csv": '2026-09-20T14:32:07,fw01,login_failed,10.0.0.5,admin',
        "xml": '<LogEntry><Source>fw01</Source><Event>login_failed</Event></LogEntry>',
        "gibberish": 'asdkjaskjd not a real log line at all !!',
    }

    for expected_format, line in samples.items():
        result = classify(line)
        print(f"Expected: {expected_format:10} -> Got: {result['format']:10} (confidence: {result['confidence']:.2f})")