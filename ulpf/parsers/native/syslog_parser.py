"""
Syslog native parser — handles both RFC 5424 (modern) and RFC 3164
(older BSD-style) messages, since real-world devices emit both.
"""
import ipaddress
import re

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID MSG
RFC5424_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d)\s"
    r"(?P<timestamp>\S+)\s(?P<hostname>\S+)\s(?P<app_name>\S+)\s"
    r"(?P<procid>\S+)\s(?P<msgid>\S+)\s(?P<msg>.*)$"
)

# RFC 3164 (older/BSD-style): [<PRI>]TIMESTAMP HOSTNAME TAG: MSG
# Timestamp has no 'T' separator and no version number, unlike RFC 5424.
RFC3164_PATTERN = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>\s*)?"
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s"
    r"(?P<hostname>\S+)\s(?P<tag>[^:]+):\s*(?P<msg>.*)$"
)

OPENSSH_APP_PATTERN = re.compile(r"^sshd(?:\([^)]*\))?(?:\[\d+\])?$")
OPENSSH_AUTH_PATTERN = re.compile(
    r"^(?P<result>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+"
    r"(?:(?:invalid user)\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?"
)
OPENSSH_INVALID_USER_PATTERN = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)"
    r"(?:\s+port\s+(?P<src_port>\d+))?"
)
OPENSSH_RHOST_PATTERN = re.compile(r"(?:^|\s)rhost=(?P<src_ip>[^;\s]+)")
OPENSSH_USER_PATTERN = re.compile(r"(?:^|[;\s])user=(?P<user>[^;\s]+)")
PAM_AUTH_FAILURE_PATTERN = re.compile(
    r"(?:^|:\s*)authentication failure(?:[;:]|$)"
)


def _decode_priority(pri: int) -> dict:
    """
    Syslog's priority value encodes two things in one number:
    facility (what kind of process logged this) and severity (how bad it is).
    Formula per RFC 5424: pri = facility * 8 + severity.
    """
    facility = pri // 8
    severity = pri % 8
    return {"facility": facility, "severity": severity}


def _openssh_fields(app_name: str, message: str) -> dict:
    if not OPENSSH_APP_PATTERN.fullmatch(app_name):
        return {}

    match = OPENSSH_AUTH_PATTERN.match(message)
    if match:
        fields = match.groupdict()
        result = {
            "user": fields["user"],
            "action": "allowed" if fields["result"] == "Accepted" else "denied",
            "auth_outcome": (
                "success" if fields["result"] == "Accepted" else "failure"
            ),
            "auth_method": fields["method"],
            "auth_service": "sshd",
        }
        _add_auth_source_address(result, fields["src_ip"])
        if fields["src_port"] is not None:
            port = int(fields["src_port"])
            if 0 <= port <= 65535:
                result["src_port"] = port
        return result

    match = OPENSSH_INVALID_USER_PATTERN.match(message)
    if match:
        fields = match.groupdict()
        result = {
            "user": match.group("user"),
            "action": "denied",
            "auth_outcome": "failure",
            "auth_service": "sshd",
        }
        _add_auth_source_address(result, fields["src_ip"])
        if fields["src_port"] is not None:
            port = int(fields["src_port"])
            if 0 <= port <= 65535:
                result["src_port"] = port
        return result

    if PAM_AUTH_FAILURE_PATTERN.search(message):
        result = {
            "action": "denied",
            "auth_outcome": "failure",
            "auth_service": "sshd",
        }
        user_match = OPENSSH_USER_PATTERN.search(message)
        if user_match:
            result["user"] = user_match.group("user")
        match = OPENSSH_RHOST_PATTERN.search(message)
        if match and match.group("src_ip") != "-":
            _add_auth_source_address(result, match.group("src_ip"))
        return result
    return {}


def _add_auth_source_address(fields: dict, address: str) -> None:
    try:
        ipaddress.ip_address(address)
    except ValueError:
        fields["auth_source_address_raw"] = address
    else:
        fields["src_ip"] = address


def parse_syslog(raw_line: str, bronze_id: str) -> dict:
    """
    Parse a raw Syslog line (RFC 5424 or RFC 3164) into structured fields.
    """
    line = raw_line.strip()

    match = RFC5424_PATTERN.match(line)
    if match:
        fields = match.groupdict()
        priority_info = _decode_priority(int(fields["pri"]))
        return {
            "bronze_id": bronze_id,
            "format": "syslog",
            "syslog_variant": "rfc5424",
            "facility": priority_info["facility"],
            "severity": priority_info["severity"],
            "timestamp": fields["timestamp"],
            "hostname": fields["hostname"],
            "app_name": fields["app_name"],
            "procid": fields["procid"],
            "msgid": fields["msgid"],
            "message": fields["msg"],
            **_openssh_fields(fields["app_name"], fields["msg"]),
        }

    match = RFC3164_PATTERN.match(line)
    if match:
        fields = match.groupdict()
        priority_info = (
            _decode_priority(int(fields["pri"])) if fields["pri"] is not None else {}
        )
        message = fields["msg"]
        return {
            "bronze_id": bronze_id,
            "format": "syslog",
            "syslog_variant": "rfc3164",
            **priority_info,
            "timestamp": fields["timestamp"],
            "hostname": fields["hostname"],
            "app_name": fields["tag"],
            "procid": None,
            "msgid": None,
            "message": message,
            **_openssh_fields(fields["tag"], message),
        }

    # Neither pattern matched — return a minimal record rather than crashing.
    # The classifier already flagged this as syslog with some confidence,
    # so we still record what we can, flagged for review.
    return {
        "bronze_id": bronze_id,
        "format": "syslog",
        "syslog_variant": "unrecognized",
        "message": line,
    }

