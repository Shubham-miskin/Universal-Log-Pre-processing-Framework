"""
Syslog native parser — handles both RFC 5424 (modern) and RFC 3164
(older BSD-style) messages, since real-world devices emit both.
"""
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

OPENSSH_AUTH_PATTERN = re.compile(
    r"^(?P<result>Accepted|Failed)\s+\S+\s+for\s+"
    r"(?:(?:invalid user)\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?"
)
OPENSSH_INVALID_USER_PATTERN = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)"
)
OPENSSH_RHOST_PATTERN = re.compile(r"(?:^|\s)rhost=(?P<src_ip>\S+)")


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
    if not app_name.startswith("sshd"):
        return {}

    match = OPENSSH_AUTH_PATTERN.match(message)
    if match:
        fields = match.groupdict()
        result = {
            "user": fields["user"],
            "src_ip": fields["src_ip"],
            "action": "allowed" if fields["result"] == "Accepted" else "denied",
        }
        if fields["src_port"] is not None:
            port = int(fields["src_port"])
            if 0 <= port <= 65535:
                result["src_port"] = port
        return result

    match = OPENSSH_INVALID_USER_PATTERN.match(message)
    if match:
        return {
            "user": match.group("user"),
            "src_ip": match.group("src_ip"),
            "action": "denied",
        }

    if message.startswith("authentication failure"):
        match = OPENSSH_RHOST_PATTERN.search(message)
        if match and match.group("src_ip") != "-":
            return {"src_ip": match.group("src_ip"), "action": "denied"}
    return {}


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

