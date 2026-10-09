"""
XML native parser.
Uses defusedxml (not the stdlib parser) because logs are untrusted input
and the standard parser is vulnerable to entity-expansion attacks.
Flattens the element tree into dot-notation keys, like the JSON parser.
"""
from collections import Counter

from defusedxml.ElementTree import ParseError, fromstring


def _flatten(element, key: str, flat: dict) -> None:
    """Walk the XML tree, writing path-style keys like LogEntry.User.Name."""
    # Attributes become key@attr, e.g. LogEntry@host
    for attr, value in element.attrib.items():
        flat[f"{key}@{attr}"] = value

    children = list(element)
    if not children:
        # Leaf element: store its text if it has any
        text = (element.text or "").strip()
        if text:
            flat[key] = text
        return

    # Repeated sibling tags get an index so they don't overwrite each other
    tag_counts = Counter(child.tag for child in children)
    seen = {}
    for child in children:
        name = child.tag
        if tag_counts[name] > 1:
            idx = seen.get(name, 0)
            seen[name] = idx + 1
            name = f"{name}[{idx}]"
        _flatten(child, f"{key}.{name}", flat)


def parse_xml(raw_line: str, bronze_id: str) -> dict:
    """
    Parse a raw XML log event into a structured record.
    Raises ValueError on malformed or malicious XML so the pipeline can quarantine it.
    """
    try:
        root = fromstring(raw_line.strip())
    except ParseError as e:
        raise ValueError(f"Invalid XML: {e}")
    # defusedxml's own security exceptions already subclass ValueError

    flat = {}
    _flatten(root, root.tag, flat)

    return {
        "bronze_id": bronze_id,
        "format": "xml",
        "fields": flat,
    }

