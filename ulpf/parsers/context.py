"""State shared by parsers while processing one input file."""
from dataclasses import dataclass, field


@dataclass
class ParseContext:
    source_name: str
    format: str | None = None
    parser_name: str | None = None
    fields: list[str] = field(default_factory=list)
    types: list[str] = field(default_factory=list)
    delimiter: str | None = None
    zeek_separator: str = "\t"
    zeek_set_separator: str = ","
    zeek_empty_field: str = "(empty)"
    zeek_unset_field: str = "-"
    warnings: list[str] = field(default_factory=list)
    sample_lines: int = 0
