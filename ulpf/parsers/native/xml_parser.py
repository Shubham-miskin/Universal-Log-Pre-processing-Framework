"""
XML native parser.
Uses defusedxml (not the stdlib parser) because logs are untrusted input
and the standard parser is vulnerable to entity-expansion attacks.
Flattens the element tree into dot-notation keys, like the JSON parser.
"""
from collections import Counter

from defusedxml.ElementTree import ParseError, fromstring


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].split(":")[-1]


def _attribute(element, name: str) -> str | None:
    for key, value in element.attrib.items():
        if _local_name(key) == name:
            return value
    return None


def _child(element, name: str):
    return next(
        (item for item in element if _local_name(item.tag) == name),
        None,
    )


def _text(element) -> str | None:
    if element is None:
        return None
    return (element.text or "").strip()


def _integer_or_text(value: str | None) -> int | str | None:
    if value is None:
        return None
    try:
        return int(value, 10)
    except ValueError:
        return value


def _xml_value(element):
    """Keep attributes, text, and repeated children in a structured XML value."""
    value = {}
    if element.attrib:
        value["@attributes"] = dict(element.attrib)
    if element.text is not None:
        value["#text"] = element.text

    children = {}
    for child in element:
        name = child.tag
        child_value = _xml_value(child)
        if name in children:
            if not isinstance(children[name], list):
                children[name] = [children[name]]
            children[name].append(child_value)
        else:
            children[name] = child_value
    if children:
        value["@children"] = children
    if element.tail is not None and element.tail.strip():
        value["@tail"] = element.tail
    return value or ""


def _windows_event_data(containers: list) -> tuple[dict, list, list]:
    fields = {}
    items = []
    additional_elements = []
    index = 0
    for container in containers:
        for element in container:
            if _local_name(element.tag) != "Data":
                additional_elements.append(_xml_value(element))
                continue
            name = _attribute(element, "Name")
            value = _text(element) or ""
            field_name = name or f"Data[{index}]"
            if field_name in fields:
                if not isinstance(fields[field_name], list):
                    fields[field_name] = [fields[field_name]]
                fields[field_name].append(value)
            else:
                fields[field_name] = value
            items.append({
                "name": name,
                "value": value,
                "attributes": dict(element.attrib),
                "xml": _xml_value(element),
            })
            index += 1
    return fields, items, additional_elements


def _parse_windows_event(root, bronze_id: str) -> dict:
    system_elements = [
        child for child in root if _local_name(child.tag) == "System"
    ]
    if not system_elements:
        raise ValueError("Windows Event XML requires a System element")
    system = system_elements[0]

    event = {"system_elements": _xml_value(system)}
    if len(system_elements) > 1:
        event["additional_system_elements"] = [
            _xml_value(element) for element in system_elements[1:]
        ]
    if root.attrib:
        event["root_attributes"] = dict(root.attrib)
    if system.attrib:
        event["system_attributes"] = dict(system.attrib)

    provider = _child(system, "Provider")
    if provider is not None:
        provider_name = _attribute(provider, "Name")
        event["provider"] = _text(provider) if provider_name is None else provider_name
        event["provider_attributes"] = dict(provider.attrib)

    scalar_elements = (
        ("EventID", "event_id", True),
        ("Version", "version", True),
        ("Level", "level", True),
        ("Task", "task", True),
        ("Opcode", "opcode", True),
        ("Keywords", "keywords", False),
        ("EventRecordID", "event_record_id", True),
        ("Channel", "channel", False),
        ("Computer", "computer", False),
    )
    for element_name, field_name, numeric in scalar_elements:
        element = _child(system, element_name)
        if element is not None:
            value = _text(element)
            event[field_name] = _integer_or_text(value) if numeric else value
            if element.attrib:
                event[f"{field_name}_attributes"] = dict(element.attrib)

    time_created = _child(system, "TimeCreated")
    if time_created is not None:
        system_time = _attribute(time_created, "SystemTime")
        timestamp = system_time if system_time is not None else _text(time_created)
        event["time_created"] = timestamp
        event["time_created_attributes"] = dict(time_created.attrib)

    for element_name, field_name in (
        ("Correlation", "correlation"),
        ("Execution", "execution"),
        ("Security", "security"),
    ):
        element = _child(system, element_name)
        if element is not None:
            event[field_name] = _xml_value(element)

    execution = _child(system, "Execution")
    if execution is not None:
        for attribute_name, field_name in (
            ("ProcessID", "process_id"),
            ("ThreadID", "thread_id"),
        ):
            value = _attribute(execution, attribute_name)
            if value is not None:
                event[field_name] = _integer_or_text(value)

    event_data_containers = [
        child for child in root if _local_name(child.tag) == "EventData"
    ]
    if event_data_containers:
        data, items, additional = _windows_event_data(event_data_containers)
        event["event_data"] = data
        event["event_data_items"] = items
        event["event_data_containers"] = [
            _xml_value(container) for container in event_data_containers
        ]
        if additional:
            event["event_data_additional_elements"] = additional

    user_data_containers = [
        child for child in root if _local_name(child.tag) == "UserData"
    ]
    if user_data_containers:
        event["user_data"] = [
            _xml_value(container) for container in user_data_containers
        ]

    known_root_elements = {"System", "EventData", "UserData"}
    additional_root_elements = [
        _xml_value(child)
        for child in root
        if _local_name(child.tag) not in known_root_elements
    ]
    if additional_root_elements:
        event["additional_root_elements"] = additional_root_elements

    parsed = {
        "bronze_id": bronze_id,
        "format": "windows_event_xml",
        "parser_name": "windows_event_xml_native",
        "windows_event": event,
    }
    if "time_created" in event:
        parsed["event_timestamp"] = event["time_created"]
    if "computer" in event:
        parsed["computer"] = event["computer"]
    if "level" in event:
        parsed["level"] = event["level"]
    return parsed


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
        raise ValueError(f"Invalid XML: {e}") from e
    # defusedxml's own security exceptions already subclass ValueError

    if _local_name(root.tag) == "Event":
        return _parse_windows_event(root, bronze_id)

    flat = {}
    _flatten(root, root.tag, flat)

    return {
        "bronze_id": bronze_id,
        "format": "xml",
        "fields": flat,
    }

