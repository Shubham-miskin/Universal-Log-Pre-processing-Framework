"""
Loads per-source settings from ulpf/sources.yaml.
"""
from pathlib import Path

import yaml

SOURCES_PATH = Path("ulpf/sources.yaml")


def load_sources() -> dict:
    """Read the sources file. No file means no sources are configured."""
    if not SOURCES_PATH.exists():
        return {}
    with open(SOURCES_PATH, encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("sources", {})


_SOURCES = load_sources()


def get_source_config(source_name: str) -> dict:
    """Settings for one source, or an empty dict if it isn't configured."""
    return _SOURCES.get(source_name, {})