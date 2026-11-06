"""
CEF (Common Event Format) native parser.
Extracts structured fields from a raw CEF log line — vendor, product,
severity, and the pipe/key-value extension fields — ready for normalization.
"""
import re

# CEF's header always has exactly these 7 pipe-separated fields, in this order,before the extension (key=value) section begins.
CEF_HEADER_FIELDS = [
    "cef_version",
    "device_vendor",
    "device_product",
    "device_version",
    "signature_id",
    "name",
    "severity",
]

from ulpf.parsers.native._shared import split_unescaped

def parse_cef(raw_line: str, bronze_id: str) -> dict:
    line = raw_line.strip()

    line = re.sub(r"^<\d{1,3}>\s*", "", line)

    # Remove the leading "CEF:" tag before splitting on pipes
    if line.startswith("CEF:"):
        line = line[len("CEF:"):]

    # Split into at most 8 pieces: the 7 header fields, plus everything after the 7th pipe (the extension section) left untouched for now
    pieces = split_unescaped(line, "|")

    # First 7 pieces are the fixed header fields; anything after that is the extension section (rejoin in case it contained more pipes)
    header_values = pieces[:7]
    extension_raw = "|".join(pieces[7:])

    # Pad with empty strings if the line was malformed and had fewer than 7 fields
    while len(header_values) < 7:
        header_values.append("")

    # Zip field names with their values into a dict.
    header = dict(zip(CEF_HEADER_FIELDS, header_values))

    # Parse the extension section into key=value pairs.
    extensions = {}
    for token in extension_raw.split(" "):
        if "=" in token:
            key, value = token.split("=", 1)
            extensions[key] = value

    # Combine everything into the final structured record, with a link back to the raw bronze event this was parsed from
    return {
        "bronze_id": bronze_id,
        "format": "cef",
        **header,
        "extensions": extensions,
    }