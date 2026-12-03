"""Parser for the standard Apache/Nginx common and combined access formats."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime


REQUEST_LINE_PATTERN = re.compile(
    r"^(?P<method>[!#$%&'*+.^_`|~0-9A-Za-z-]+)\s+"
    r"(?P<request_uri>\S+)\s+HTTP/(?P<version>\d(?:\.\d{1,2})?)$"
)
CLIENT_HOST_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")


def _skip_spaces(line: str, position: int) -> int:
    while position < len(line) and line[position].isspace():
        position += 1
    return position


def _read_token(line: str, position: int) -> tuple[str, int]:
    position = _skip_spaces(line, position)
    start = position
    while position < len(line) and not line[position].isspace():
        position += 1
    if start == position:
        raise ValueError("Access log ended before a required token")
    return line[start:position], position


def _read_bracketed(line: str, position: int) -> tuple[str, int]:
    position = _skip_spaces(line, position)
    if position >= len(line) or line[position] != "[":
        raise ValueError("Access log timestamp must be bracketed")
    end = line.find("]", position + 1)
    if end < 0:
        raise ValueError("Access log timestamp has no closing bracket")
    return line[position + 1:end], end + 1


def _read_quoted(line: str, position: int) -> tuple[str, int]:
    position = _skip_spaces(line, position)
    if position >= len(line) or line[position] != '"':
        raise ValueError("Access log request and combined fields must be quoted")
    position += 1
    value = []
    while position < len(line):
        character = line[position]
        if character == '"':
            return "".join(value), position + 1
        if character == "\\" and position + 1 < len(line):
            following = line[position + 1]
            if following in {'"', "\\"}:
                value.append(following)
                position += 2
                continue
        value.append(character)
        position += 1
    raise ValueError("Access log contains an unterminated quoted field")


def _client_ip_and_host(value: str) -> tuple[str | None, str | None]:
    if value == "-":
        return None, None
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        return str(ipaddress.ip_address(candidate)), None
    except ValueError:
        if not CLIENT_HOST_PATTERN.fullmatch(value):
            raise ValueError(f"Invalid access-log client address: {value!r}")
        return None, value


def parse_http_access(raw_line: str, bronze_id: str) -> dict:
    """Parse one common or combined access-log line without whitespace splitting."""
    line = raw_line.rstrip("\r\n")
    if not line:
        raise ValueError("Empty HTTP access-log line")

    client, position = _read_token(line, 0)
    ident, position = _read_token(line, position)
    authuser, position = _read_token(line, position)
    timestamp, position = _read_bracketed(line, position)
    request_line, position = _read_quoted(line, position)
    status_text, position = _read_token(line, position)
    response_bytes_text, position = _read_token(line, position)

    try:
        datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError as error:
        raise ValueError(f"Invalid HTTP access-log timestamp: {timestamp!r}") from error

    request_match = REQUEST_LINE_PATTERN.fullmatch(request_line)
    if request_match is None:
        raise ValueError(f"Invalid HTTP request line: {request_line!r}")

    try:
        status_code = int(status_text)
    except ValueError as error:
        raise ValueError(f"Invalid HTTP status code: {status_text!r}") from error
    if not 100 <= status_code <= 599:
        raise ValueError(f"HTTP status code out of range: {status_code}")

    if response_bytes_text == "-":
        response_bytes = None
    else:
        try:
            response_bytes = int(response_bytes_text)
        except ValueError as error:
            raise ValueError(
                f"Invalid HTTP response byte count: {response_bytes_text!r}"
            ) from error
        if response_bytes < 0:
            raise ValueError(f"HTTP response byte count cannot be negative: {response_bytes}")

    position = _skip_spaces(line, position)
    referrer = None
    user_agent = None
    if position < len(line):
        referrer, position = _read_quoted(line, position)
        user_agent, position = _read_quoted(line, position)
        if _skip_spaces(line, position) != len(line):
            raise ValueError("Unexpected trailing data after HTTP combined fields")

    client_ip, client_host = _client_ip_and_host(client)
    parsed = {
        "bronze_id": bronze_id,
        "format": "http_access",
        "parser_name": "http_access_native",
        "timestamp": timestamp,
        "client_ip": client_ip,
        "request_line": request_line,
        "method": request_match.group("method"),
        "request_uri": request_match.group("request_uri"),
        "http_version": request_match.group("version"),
        "status_code": status_code,
        "response_bytes": response_bytes,
        "referrer": None if referrer in {None, "-"} else referrer,
        "user_agent": None if user_agent in {None, "-"} else user_agent,
        "fields": {
            "ident": ident,
            "authuser": authuser,
        },
    }
    if client_host is not None:
        parsed["client_host"] = client_host
    return parsed


def detect_http_access(raw_line: str, _context=None) -> float:
    """Only select the HTTP parser when the entire record matches a known format."""
    try:
        parse_http_access(raw_line, "detection")
    except ValueError:
        return 0.0
    return 0.99
