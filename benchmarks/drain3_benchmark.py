"""
Benchmark: how well does Drain3 group real log formats when we do NOT know their headers?
Uses Loghub 2k samples (2,000 lines each, with hand-annotated ground truth).
Scores are grouping accuracy: a line counts only if Drain3 puts it in a group holding
exactly the same lines as its ground-truth group (1.0 = perfect).
Columns:
  nothing:  the old setup (Drain3 depth 4, similarity 0.4, whole line, no grouping of [..] words)
  default:  the default profile (no cut; depth 3, similarity 0.7; [..] and ".." words grouped)
  learned:  the default plus a cut learned from the first 200 lines of each dataset
  ceiling:  the message text alone with the default settings (cannot be reached in real use)
NOTE: this method was designed while looking at these same 16 datasets, so the numbers are
optimistic for formats we have never seen.
"""
import csv
from collections import defaultdict
from pathlib import Path
 
from ulpf.parsers.unknown_profile import (DEFAULT_PROFILE, SAMPLE_LINES, apply_cut, collapse_groups,
                                          learn_profile, make_miner)
 
DATA_DIR = Path("data/loghub")
DATASETS = ["OpenSSH", "Linux", "Apache", "HDFS", "Hadoop", "Zookeeper", "Android", "Spark",
            "Thunderbird", "BGL", "Proxifier", "HealthApp", "Mac", "OpenStack", "HPC", "Windows"]
 
 
def load_dataset(name: str) -> tuple[list[str], list[str], list[str]]:
    """Return (raw lines, message-only text, ground-truth template ids), row-aligned."""
    with open(DATA_DIR / f"{name}_2k.log", encoding="utf-8", errors="replace") as f:
        raw_lines = [line.rstrip("\r\n") for line in f]
    with open(DATA_DIR / f"{name}_2k.log_structured.csv", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        columns = set(reader.fieldnames or [])
        if not {"Content", "EventId"}.issubset(columns):
            raise ValueError(f"{name}: expected Content and EventId columns, found {sorted(columns)}")
        rows = list(reader)
    # Line N of the log must be row N of the CSV, or the accuracy numbers are meaningless
    if len(raw_lines) != len(rows):
        raise ValueError(f"{name}: {len(raw_lines)} log lines but {len(rows)} CSV rows")
    return raw_lines, [r["Content"] for r in rows], [r["EventId"] for r in rows]
 
 
def run_drain3(lines: list[str], depth: int, sim_th: float) -> list[int]:
    """Feed lines to a fresh Drain3 miner; return the cluster id each line was assigned."""
    miner = make_miner(depth, sim_th)
    return [miner.add_log_message(line.strip() or "<EMPTY>")["cluster_id"] for line in lines]
 
 
def grouping_accuracy(truth: list[str], predicted: list[int]) -> float:
    """Share of lines whose predicted group has exactly the same members as their true group."""
    truth_groups, pred_groups = defaultdict(set), defaultdict(set)
    for i, (t, p) in enumerate(zip(truth, predicted)):
        truth_groups[t].add(i)
        pred_groups[p].add(i)
    correct = 0
    for members in truth_groups.values():
        if pred_groups[predicted[next(iter(members))]] == members:
            correct += len(members)
    return correct / len(truth)
 
 
def score_with_profile(raw: list[str], truth: list[str], profile: dict) -> float:
    """Cut each line with the profile, group [..] words, mine templates, and score."""
    contents = [collapse_groups(apply_cut(line.strip(), profile)[1]) for line in raw]
    return grouping_accuracy(truth, run_drain3(contents, profile["depth"], profile["sim_th"]))
 
 
if __name__ == "__main__":
    print(f"{'dataset':12} | {'nothing':>8} {'default':>8} {'learned':>8} {'ceiling':>8} | words cut")
    totals = [0.0] * 4
    for name in DATASETS:
        raw, messages, truth = load_dataset(name)
 
        nothing = grouping_accuracy(truth, run_drain3(raw, 4, 0.4))
        default = score_with_profile(raw, truth, DEFAULT_PROFILE)
        profile = learn_profile(name, raw[:SAMPLE_LINES], save=False)
        learned = score_with_profile(raw, truth, profile)
        ceiling = grouping_accuracy(truth, run_drain3([collapse_groups(m) for m in messages],
                                                      DEFAULT_PROFILE["depth"], DEFAULT_PROFILE["sim_th"]))
 
        for i, v in enumerate((nothing, default, learned, ceiling)):
            totals[i] += v
        print(f"{name:12} | {nothing:8.3f} {default:8.3f} {learned:8.3f} {ceiling:8.3f} | {profile['k']}")
 
    n = len(DATASETS)
    print(f"{'average':12} | " + " ".join(f"{t / n:8.3f}" for t in totals) + " |")
 