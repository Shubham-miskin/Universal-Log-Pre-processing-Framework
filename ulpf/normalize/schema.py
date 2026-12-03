"""
Unified final event schema.
A flat subset of OCSF-style fields: every source, whatever its original
format, gets mapped into this one shape. The original payload and anything we can't map go in
the final event record so no information is lost.
so no information from the parsed record is lost.
"""
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

SCHEMA_VERSION = "0.1"
ProcessingState = Literal[
    "accepted",
    "parsed",
    "mapped",
    "semantically_validated",
    "parsed_unmapped",
]


class NormalizedEvent(BaseModel):
    # Traceability and lossless raw data
    bronze_id: str
    source_name: str
    source_format: str  # cef, leef, json, syslog, csv, xml, unknown
    schema_version: str = SCHEMA_VERSION
    raw_payload: str | None = None
    parser_name: str | None = None
    parser_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    parser_evidence: str | None = None
    processing_state: ProcessingState
    quality_status: str = "mapped"
    warnings: list[str] = Field(default_factory=list)
    record_type: str = "event"

    # What happened
    time: str | None = None
    category: str = "other"  # network_activity, authentication, system, other
    activity: str | None = None
    severity_id: int = Field(default=0, ge=0, le=6)  # 0 unknown, 1 info ... 5 critical, 6 fatal
    action: str | None = None  # allowed, denied, ...
    message: str | None = None

    # Authentication details; username and source address use user and src_ip.
    auth_outcome: Literal["success", "failure"] | None = None
    auth_method: str | None = None
    auth_service: str | None = None

    # HTTP access-log fields
    http_method: str | None = None
    http_request_uri: str | None = None
    http_version: str | None = None
    http_status_code: int | None = Field(default=None, ge=100, le=599)
    http_response_bytes: int | None = Field(default=None, ge=0)
    http_referrer: str | None = None
    http_user_agent: str | None = None

    # DNS query and response attributes from structured DNS logs.
    dns_query_name: str | None = None
    dns_query_type: str | None = None
    dns_response_code: str | None = None

    # Structured Windows Event XML details, including variable EventData.
    windows_event: dict[str, object] | None = None

    # Who and where
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    user: str | None = None
    hostname: str | None = None
    device_vendor: str | None = None
    device_product: str | None = None

    # Every source field we didn't map, kept as-is
    unmapped: dict = Field(default_factory=dict)
