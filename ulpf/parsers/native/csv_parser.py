"""
CSV native parser.
Uses Python's csv module (not str.split) so quoted fields containing
commas, like "Smith, John", are handled correctly.
"""
import csv


def parse_csv(raw_line: str, bronze_id: str, columns: list[str] | None = None) -> dict:
    """
    Parse one CSV log line into a structured record.
    columns: field names for each position (from the source's config).
             If omitted, fields are named col_0, col_1, ...
    Raises ValueError on empty input so the pipeline can quarantine it.
    """
    line = raw_line.strip()
    if not line:
        raise ValueError("Empty CSV line")

    # csv.reader expects an iterable of lines, so wrap our single line in a list
    values = next(csv.reader([line]))

    # Use supplied column names where available, generic names for the rest
    fields = {}
    for i, value in enumerate(values):
        name = columns[i] if columns and i < len(columns) else f"col_{i}"
        fields[name] = value

    return {
        "bronze_id": bronze_id,
        "format": "csv",
        "fields": fields,
    }

