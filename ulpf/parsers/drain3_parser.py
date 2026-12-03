"""
Drain3 fallback parser for logs the classifier couldn't identify.
Drain3 learns message templates from the stream of logs it sees. Each source gets its
own miner. How a source is read comes from its profile (see unknown_profile.py): the
default needs no setup, `learn_profile` improves it from sample lines, and a header_regex
in sources.yaml overrides the learned cut. The header part is kept in the record.
"""
import logging
 
from drain3 import TemplateMiner
 
from ulpf.parsers.unknown_profile import (MIN_LEARN_LINES, apply_cut, collapse_groups, get_profile,
                                          make_miner as _make_miner)
 
log = logging.getLogger(__name__)
 
_miners: dict[tuple, TemplateMiner] = {}  # one miner per source and profile
_seen: dict[str, dict] = {}               # per-source line counters for the "learn this source" reminder
 
 
def make_miner(depth: int = 3, sim_th: float = 0.7) -> TemplateMiner:
    """A fresh miner with our masking rules (default = the default profile's settings)."""
    return _make_miner(depth, sim_th)
 
 
def _remind_to_learn(source_name: str, profile: dict, header_regex: str | None) -> None:
    """Once per source: a source still on the default profile after enough lines should learn its profile."""
    if profile.get("learned") or header_regex:
        return
    s = _seen.setdefault(source_name, {"lines": 0, "reminded": False})
    s["lines"] += 1
    if not s["reminded"] and s["lines"] >= MIN_LEARN_LINES:
        s["reminded"] = True
        log.warning(
            "Source '%s' has been read with the default profile for %d lines. For better template "
            "grouping, learn its profile from a sample of its logs: "
            "python -m ulpf.parsers.unknown_profile --source %s --file <sample log with 100+ lines> "
            "(or set a header_regex for it in ulpf/sources.yaml).",
            source_name, s["lines"], source_name,
        )
 
 
def source_status() -> dict:
    """Per-source counters: lines read on the default profile, and whether the reminder was sent."""
    return {name: dict(s) for name, s in _seen.items()}
 
 
def parse_drain3(raw_line: str, bronze_id: str, source_name: str = "default",
                 header_regex: str | None = None) -> dict:
    """
    Mine a template from an unknown-format log line.
    Raises ValueError on empty input so the pipeline can quarantine it.
    """
    line = raw_line.strip()
    if not line:
        raise ValueError("Empty log line")
 
    profile = get_profile(source_name)
    header, content = apply_cut(line, profile, header_regex)
    _remind_to_learn(source_name, profile, header_regex)
 
    key = (source_name, profile["cut"], profile.get("k", 0), profile["depth"], profile["sim_th"], header_regex)
    miner = _miners.setdefault(key, _make_miner(profile["depth"], profile["sim_th"]))
 
    # Mine on the grouped text ([...] and "..." as single words); the record keeps the original
    mined_text = collapse_groups(content)
    result = miner.add_log_message(mined_text)
    template = result["template_mined"]
 
    # Pull out the actual values that sat in the variable slots
    params = miner.extract_parameters(template, mined_text)
    parameters = [p.value for p in params] if params else []
 
    return {
        "bronze_id": bronze_id,
        "format": "unknown",
        "parser_name": "drain3",
        "template_id": result["cluster_id"],
        "template": template,
        "parameters": parameters,
        "header": header,
        "message": content,
    }