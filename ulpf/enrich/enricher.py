"""
Gold layer enrichment: adds context to a normalized event.
Everything here works offline, which keeps it air-gap friendly.
"""
import ipaddress
from pathlib import Path

import yaml

from ulpf.normalize.schema import NormalizedEvent

RULES_PATH = Path("ulpf/enrich/mitre_rules.yaml")
GEOIP_DB = Path("data/GeoLite2-Country.mmdb")  # optional; GeoIP is skipped if absent

SEVERITY_LABELS = {0: "unknown", 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical", 6: "fatal"}

with open(RULES_PATH, encoding="utf-8") as f:
    MITRE_RULES = yaml.safe_load(f)["rules"]

# Open the GeoIP database once at startup, if the file is there
_geo_reader = None
if GEOIP_DB.exists():
    import geoip2.database
    _geo_reader = geoip2.database.Reader(str(GEOIP_DB))


def ip_scope(ip: str | None) -> str | None:
    """Classify an IP as loopback, private, public, reserved or invalid."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_global:
        return "public"
    return "reserved"  # multicast, shared address space, etc.


def geo_country(ip: str | None) -> str | None:
    """Two-letter country code for a public IP, or None if unavailable."""
    if _geo_reader is None or ip_scope(ip) != "public":
        return None
    try:
        return _geo_reader.country(ip).country.iso_code
    except Exception:  # IP not in the database
        return None


def mitre_tags(event: NormalizedEvent) -> list[dict]:
    """Return every MITRE rule whose keywords appear in the event's text."""
    text = " ".join(filter(None, [event.activity, event.message])).lower()
    return [
        {"tactic": r["tactic"], "technique_id": r["technique_id"], "technique": r["technique"]}
        for r in MITRE_RULES
        if any(keyword in text for keyword in r["keywords"])
    ]


def enrich(event: NormalizedEvent) -> dict:
    """Build the Gold record: the full normalized event plus an 'enrichment' block."""
    record = event.model_dump(exclude_none=True)
    enrichment = {
        "src_ip_scope": ip_scope(event.src_ip),
        "dst_ip_scope": ip_scope(event.dst_ip),
        "src_country": geo_country(event.src_ip),
        "dst_country": geo_country(event.dst_ip),
        "severity_label": SEVERITY_LABELS.get(event.severity_id, "unknown"),
    }
    record["enrichment"] = {k: v for k, v in enrichment.items() if v is not None}
    record["enrichment"]["mitre"] = mitre_tags(event)
    return record

