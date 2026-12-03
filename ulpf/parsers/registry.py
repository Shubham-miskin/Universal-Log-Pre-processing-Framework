"""Small registry for optional structured parser detectors."""
from dataclasses import dataclass
from typing import Callable

from ulpf.parsers.context import ParseContext


@dataclass(frozen=True)
class ParserCandidate:
    name: str
    format: str
    detect: Callable[[str, ParseContext | None], float]
    priority: int = 0


_CANDIDATES: list[ParserCandidate] = []


def register_candidate(candidate: ParserCandidate) -> None:
    _CANDIDATES.append(candidate)


def candidates() -> tuple[ParserCandidate, ...]:
    return tuple(_CANDIDATES)


def best_candidate(raw_line: str, context: ParseContext | None = None) -> ParserCandidate | None:
    scored = [(candidate.detect(raw_line, context), candidate) for candidate in _CANDIDATES]
    matches = [(score, candidate) for score, candidate in scored if score > 0]
    return max(matches, key=lambda item: (item[0], item[1].priority))[1] if matches else None


def _register_builtins() -> None:
    from ulpf.parsers.native.key_value_parser import detect_key_value
    from ulpf.parsers.native.delimited_parser import detect_delimited
    from ulpf.parsers.native.http_access_parser import detect_http_access

    register_candidate(ParserCandidate("key_value", "key_value", detect_key_value, priority=70))
    register_candidate(ParserCandidate("delimited", "delimited", detect_delimited, priority=60))
    register_candidate(
        ParserCandidate("http_access", "http_access", detect_http_access, priority=100)
    )


_register_builtins()
