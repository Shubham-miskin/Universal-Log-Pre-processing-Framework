"""
Header-free handling of unknown-format logs.
 
Problem: Drain3 must read the message part of a log line, but every line starts with a
header (date, host, level...) whose layout differs on every system. We do NOT try to
recognise header formats. Three generic steps instead:
 
1. Group words that belong together: text inside [...] or "..." becomes one word, so a
   thread name like [IPC Server handler 3] no longer changes how many words a line has.
2. Drain3 settings that tolerate headers: depth 3 (do not route on the first words) and
   similarity 0.7 (constant header words must not glue different events together).
3. Learned cut (per source, from ~200 sample lines): turn numbers into <NUM>, then find
   how many leading words are the same on (almost) every line. Those are header, so
   they are cut off before mining. The result is saved in data/profiles/<source>.json.
   Without a learned profile the source simply uses steps 1 and 2.
 
A header_regex in sources.yaml still overrides the learned cut for a source (most exact).
The cut never loses data: header + content always equals the original line.
"""
import json
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
 
from drain3 import TemplateMiner
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig
 
PROFILES_DIR = Path("data/profiles")
DEFAULT_PROFILE = {"cut": "none", "k": 0, "depth": 3, "sim_th": 0.7}
 
MIN_LEARN_LINES = 100   # fewer sample lines than this: keep the default (50 learned noticeably worse)
SAMPLE_LINES = 200      # how many lines learning looks at
MAX_CUT_WORDS = 12      # never cut more than this many leading words
SAME_SHARE = 0.9        # a leading word counts as header if this share of lines have the same masked value
 
 
def make_miner(depth: int = 3, sim_th: float = 0.7) -> TemplateMiner:
    """A fresh Drain3 miner with our variable masks and the given settings."""
    config = TemplateMinerConfig()
    config.profiling_enabled = False
    config.drain_depth = depth
    config.drain_sim_th = sim_th
    # IPs first, or the digits inside an IP would be eaten by the number rule
    config.masking_instructions = [
        MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IP"),
        MaskingInstruction(r"\b\d+\b", "NUM"),
    ]
    return TemplateMiner(config=config)
 
 
_MASKER = make_miner().masker
 
 
def collapse_groups(line: str) -> str:
    """
    Join the words inside [...] or "..." into one word by turning their spaces into '_'.
    The length does not change, so positions in the result match the original line.
    Lines with an unclosed bracket or quote are returned unchanged.
    """
    out, depth, in_quote = [], 0, False
    for ch in line:
        if ch == '"':
            in_quote = not in_quote
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        out.append("_" if ch == " " and (depth > 0 or in_quote) else ch)
    return line if (depth > 0 or in_quote) else "".join(out)
 
 
@lru_cache(maxsize=64)
def _compile(pattern: str) -> re.Pattern:
    return re.compile(pattern)
 
 
def apply_cut(line: str, profile: dict, header_regex: str | None = None) -> tuple[str, str]:
    """Return (header, content) for a line. header + content is always the original text."""
    if header_regex:  # the source's own pattern wins
        m = _compile(header_regex).match(line)
        if m and 0 < m.end() < len(line):
            return line[:m.end()].strip(), line[m.end():]
 
    k = profile.get("k", 0)
    if profile.get("cut") == "words" and k > 0:
        # count words on the grouped version; positions are identical in the original
        m = _compile(r"^\s*(?:\S+\s+){%d}" % k).match(collapse_groups(line))
        if m and m.end() < len(line):
            return line[:m.end()].strip(), line[m.end():]
    return "", line
 
 
def learn_cut(lines: list[str], same_share: float = SAME_SHARE) -> int:
    """
    How many leading words look the same on (almost) every line once numbers are masked?
    Header words do ("Dec <NUM> <NUM>:<NUM>:<NUM> host"); message words do not.
    """
    words = [_MASKER.mask(collapse_groups(x.strip())).split() for x in lines]
    for i in range(MAX_CUT_WORDS):
        values = [w[i] for w in words if len(w) > i]
        if len(values) < 0.9 * len(words):
            return i
        if Counter(values).most_common(1)[0][1] / len(values) < same_share:
            return i
    return MAX_CUT_WORDS
 
 
def _safe_name(source_name: str) -> str:
    return re.sub(r"[^\w.\-]", "_", source_name)
 
 
_cache: dict[str, dict] = {}
 
 
def learn_profile(source_name: str, sample_lines: list[str], save: bool = True) -> dict:
    """Learn how to read a source from sample lines and remember it."""
    lines = [x for x in sample_lines if x.strip()][:SAMPLE_LINES]
    if len(lines) < MIN_LEARN_LINES:
        return {**DEFAULT_PROFILE, "learned": False,
                "note": f"only {len(lines)} usable lines; need at least {MIN_LEARN_LINES}"}
 
    k = learn_cut(lines)
    profile = {"cut": "words" if k > 0 else "none", "k": k,
               "depth": DEFAULT_PROFILE["depth"], "sim_th": DEFAULT_PROFILE["sim_th"],
               "learned": True, "lines_used": len(lines)}
    _cache[source_name] = profile
    if save:
        PROFILES_DIR.mkdir(parents=True, exist_ok=True)
        with open(PROFILES_DIR / f"{_safe_name(source_name)}.json", "w", encoding="utf-8") as f:
            json.dump(profile, f, indent=2)
    return profile
 
 
def get_profile(source_name: str) -> dict:
    """The learned profile for a source if there is one, else the safe default."""
    if source_name in _cache:
        return _cache[source_name]
    profile = dict(DEFAULT_PROFILE)
    path = PROFILES_DIR / f"{_safe_name(source_name)}.json"
    if path.exists():
        with open(path, encoding="utf-8") as f:
            profile = json.load(f)
    _cache[source_name] = profile
    return profile
 
 
