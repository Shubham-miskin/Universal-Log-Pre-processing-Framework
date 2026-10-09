"""
LEEF (Log Event Extended Format) native parser.
Structurally similar to CEF: a pipe-separated header followed by an
extension section — but LEEF's extensions are tab-separated key=value
pairs, and its header has 6 fixed fields (no severity field, unlike CEF).
"""
from ulpf.parsers.native._shared import split_unescaped

# LEEF's header always has exactly these 6 pipe-separated fields, in this order, before the extension (key=value) section begins.
LEEF_HEADER_FIELDS = [
    "leef_version",
    "device_vendor",
    "device_product",
    "device_version",
    "event_id",
]


def parse_leef(raw_line: str, bronze_id: str) -> dict:
    line = raw_line.strip()

    # Remove the leading "LEEF:" tag before splitting on pipes
    if line.startswith("LEEF:"):
        line = line[len("LEEF:"):]

    # Split into header pieces plus everything after (the extension section)
    pieces = split_unescaped(line, "|")

    # First 6 pieces are the fixed header fields; anything after that is the extension section (rejoin in case it contained more pipes)
    header_values = pieces[:5]
    extension_raw = "|".join(pieces[5:])

    # Pad with empty strings if the line was malformed and had fewer than 5 fields
    while len(header_values) < 5:
        header_values.append("")

    # Zip field names with their values into a dict
    header = dict(zip(LEEF_HEADER_FIELDS, header_values))

    # we detect which delimiter is actually present.
    delimiter = "\t" if "\t" in extension_raw else " "

    extensions = {}
    for token in extension_raw.split(delimiter):
        if "=" in token:
            key, value = token.split("=", 1)
            extensions[key] = value

    # Combine everything into the final structured record, with a link
    # back to the raw bronze event this was parsed from
    return {
        "bronze_id": bronze_id,
        "format": "leef",
        **header,
        "extensions": extensions,
    }


