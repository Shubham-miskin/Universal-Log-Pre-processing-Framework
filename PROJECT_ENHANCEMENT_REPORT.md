# ULPF Project Enhancement Report

Assessment date: 2026-12-02

## 1. Original project overview

The Universal Log Pre-processing Framework (ULPF) is a Python 3.12+ command-line
application for lossless log ingestion and preprocessing. Its architecture is:

```text
Plain/gzip input
  -> bounded line reader
  -> source configuration and format/parser detection
  -> native parser or Drain3 fallback
  -> YAML-driven mapping into a Pydantic event schema
  -> offline enrichment
  -> JSONL event output

Failures -> quarantine -> optional reprocessing
```

Ingestion also supports checkpoints, optional in-file and persistent
deduplication, output rotation/partitioning, manifests, machine-readable metrics,
retention, and free-space checks. Docker Compose disables container networking
for offline processing.

The project uses `uv`, Pydantic, PyYAML, Drain3, GeoIP2, `defusedxml`, SQLite
from the Python standard library, and Docker. Unit and integration tests use
`unittest`.

## 2. Initial problems and limitations

The repository already had useful operational foundations, but this review found
these important gaps:

1. **Semantic quality was easy to overstate.** Generic JSON records with no
   recognized fields retained their data but were marked `normalized`.
2. **Summary terminology conflated acceptance and normalization.** The
   `normalized` count included successfully written `parsed_unmapped` events.
3. **Persistent deduplication could lose a retry.** A fingerprint was committed
   before event/quarantine processing. If processing was interrupted at that
   point, the next run could skip the line.
4. **The line-size guard did not bound the read.** Iterating a text file read a
   complete physical line into memory before truncating it to the configured
   maximum.
5. **The measured LogHub workload had poor semantic coverage.** The existing
   benchmark snapshot processed 32,000 records from 16 datasets, but all were
   `parsed_unmapped` and none had meaningful common-field normalization.
6. **Production source requirements are not defined.** Without a chosen set of
   target log sources and representative labeled examples, source-specific
   mappings and meaningful field-accuracy targets cannot be designed reliably.

## 3. Prioritized enhancement roadmap

Complexity estimates are relative and assume the current offline CLI architecture.

| Priority / feature | What it does and why it matters | Real-world value | Likely files | Complexity | Validation |
|---|---|---|---|---|---|
| **Done: generic JSON extraction and truthful quality** | Promote compatible common JSON aliases; keep unknown or invalid values in `unmapped`; label records with no mapped fields `parsed_unmapped`. | Common JSON sources become useful without sacrificing raw data or claiming unsupported normalization. | `ulpf/normalize/mapper.py`, `tests/test_unit.py`, `tests/test_integration.py` | Low-medium | Alias/type edge cases, preservation, and end-to-end quality status. |
| **Done: safer persistent deduplication** | Check for an existing fingerprint first and store a new one only after the line has been handled. | Avoids an interrupted parser/output attempt causing a future run to silently skip that input. | `ulpf/ingestion/dedup.py`, `ulpf/ingestion/file_ingest.py` | Medium | Fault-inject interruption before processing, resume, and verify one retained record; verify opt-in behavior. |
| **Done: separate accepted and semantically normalized counts** | Add `semantically_normalized` while retaining `normalized` as a backward-compatible alias for `accepted`. | Operators can distinguish successful retention from useful field extraction in summaries and metrics. | `ulpf/ingestion/file_ingest.py`, `README.md`, integration tests | Low | Compare mapped and unmapped input summaries and emitted metrics. |
| **Done: bounded individual-line reading** | Read at most the configured line limit plus line-ending allowance at a time, then drain oversized lines in bounded chunks. | Prevents a single enormous or unterminated record from requiring memory proportional to its full size. | `ulpf/ingestion/input.py`, `tests/test_unit.py` | Medium | Assert read-size limits; test terminated/unterminated oversized lines, truncation, and gzip. |
| **Next: mappings for selected production sources** | Add source-specific mappings, categories, and parser routing for the sources you actually operate. | Converts retained records into useful normalized events for dashboards, detection, or downstream analytics. | `ulpf/sources.yaml`, `ulpf/mappings/`, parser modules as needed, tests | Medium-high | Golden samples per source; required-field precision/recall and raw-payload preservation. |
| **Next: field-level quality benchmark** | Compare mapped events to labeled expected fields, not just Drain3 template grouping or throughput. | Prevents parser changes from silently degrading security or operational fields. | `benchmarks/`, `tests/`, optionally `ulpf/ingestion/metrics.py` | Medium | CI assertions for field-level precision/recall, coverage, quarantine rate, and regressions. |
| **Next: privacy and deployment hardening** | Define redaction/retention policy, container user, filesystem permissions, and secret/config handling. | Reduces exposure of credentials and personal data in raw events, quarantine, and mounted volumes. | `ulpf/events/`, `ulpf/quarantine/`, `ulpf/ingestion/safety.py`, `Dockerfile`, Compose docs | Medium-high | No-secret-leak fixtures, retention boundary tests, and container write/read checks. |
| **Later: production integrations and scale testing** | Add only the sink or deployment mode needed by the selected use case; measure larger workloads before adding concurrency. | Makes delivery operationally useful without creating unmaintainable connector or concurrency complexity. | Writer interface, ingestion orchestration, deployment/CI configuration | High | End-to-end delivery/retry tests, backpressure and failure tests, representative load tests. |

### Features considered but skipped for now

- **A general ML/LLM parser:** skipped because it would add operational,
  privacy, dependency, and accuracy risks without labeled data or a defined
  source target.
- **Many connectors at once:** skipped; there is no confirmed destination or
  delivery contract yet. Start with one required sink after source selection.
- **Parallel ingestion:** skipped pending representative profiling. The prior
  benchmark was CPU-bound, but correctness and semantic coverage are more
  urgent than adding concurrency.
- **A wholesale schema or architecture rewrite:** skipped because the current
  parser/mapping pipeline is modular and the measured gaps can be addressed
  incrementally.

## 4. Features successfully implemented

1. Generic JSON aliases are promoted to common fields only when values fit the
   expected type; incompatible and unfamiliar fields remain losslessly in
   `unmapped`.
2. Generic JSON with no safely mapped fields is marked `parsed_unmapped`.
3. Persistent duplicate fingerprints are checked before processing and added
   only after the line has been handled.
4. Summaries and metrics expose `semantically_normalized` separately from
   accepted events, without removing the existing `normalized` field.
5. Input lines are read in capped chunks; oversized lines are truncated and
   quarantined without first materializing the full line.

## 5. Detailed modifications

- `ulpf/normalize/mapper.py`: added conservative JSON alias value checks,
  promoted recognized JSON aliases, and corrected quality status for JSON with
  no mapped values.
- `ulpf/ingestion/dedup.py`: added separate lookup and insertion operations for
  fingerprints.
- `ulpf/ingestion/file_ingest.py`: persistent deduplication now checks before
  processing and inserts after event/quarantine handling; an index is opened
  only when deduplication is enabled. Summaries expose
  `semantically_normalized`; CLI output reports accepted and semantic counts.
- `ulpf/ingestion/input.py`: replaced whole-line iteration with bounded
  `readline` calls and bounded draining of oversized lines.
- `tests/test_unit.py`, `tests/test_integration.py`: added type/preservation,
  quality-status, interruption/retry, dedup opt-in, summary, and bounded-read
  coverage.
- `README.md`: documented JSON alias behavior, dedup flag semantics, the
  distinction between accepted and semantic counts, and the bounded input
  behavior.

## 6. Files created, modified, or deleted

**Created**

- `PROJECT_ENHANCEMENT_REPORT.md` (this report)

**Modified by this enhancement**

- `README.md`
- `ulpf/normalize/mapper.py`
- `ulpf/ingestion/dedup.py`
- `ulpf/ingestion/file_ingest.py`
- `ulpf/ingestion/input.py`
- `tests/test_unit.py`
- `tests/test_integration.py`

**Deleted:** none.

At task start, the worktree already contained unrelated changes in `.gitignore`,
`pyproject.toml`, `uv.lock`, and the `data/log-zoo` / `data/zeek-samples` paths,
plus an untracked `BENCHMARK-REPORT.md`. These were preserved and were not part
of this enhancement.

## 7. Technologies and dependencies

No dependencies were added, removed, or upgraded for this enhancement. The
existing runtime is Python 3.12+, managed with `uv`; the changes use the
project's existing Pydantic, PyYAML, SQLite, and standard-library I/O patterns.
The pre-existing local changes to dependency files were left untouched.

## 8. Testing performed per feature

- **JSON normalization:** focused generic-JSON unit tests and an integration
  test verified common aliases, safe port types, preservation of unknown data,
  and `parsed_unmapped` status when nothing maps.
- **Persistent deduplication:** the new interruption test failed before the
  implementation (`normalized` was 0 on retry), then passed after the fix.
  Existing cross-run dedup behavior and opt-in behavior also passed.
- **Quality reporting:** an integration test compared a generic unmapped JSON
  event with a configured authentication event and checked the metrics output.
- **Bounded reads:** the test verified every read request was at most
  `max_line_length + 2`, for both newline-terminated and unterminated oversized
  lines. Existing truncation and gzip tests passed.
- **Regression and startup:** `uv run python -m unittest discover -s tests -v`,
  `uv run python -m compileall -q ulpf benchmarks tests`, and
  `uv run python -m ulpf --help` were run after the changes.

## 9. Test results and regression status

- Baseline before edits: **74 tests passed**.
- Final suite: **81 tests passed**.
- Python compilation: **passed**.
- CLI help/startup: **passed**.
- `git diff --check`: **passed**.
- No dependency installation or manifest change was required for these features.

The full LogHub benchmark and Docker build were not rerun. The changes do not
alter Drain3's benchmark implementation; persistent-dedup performance under
large workloads and container permission behavior remain unmeasured.

## 10. Bugs discovered and fixes applied

| Bug | Before | Fix |
|---|---|---|
| Generic JSON quality overstatement | Unmapped JSON was labeled `normalized`. | Mark it `parsed_unmapped` unless a common or explicitly mapped field is populated. |
| Dedup index poisoning | A fingerprint was committed before processing; an interruption could make retry skip the record. | Lookup first, then insert after event/quarantine handling; verified with fault injection. |
| Unbounded physical-line allocation | The max length check ran only after file iteration read a complete line. | Read and drain in bounded chunks while preserving truncation/quarantine behavior. |
| Ambiguous operational counts | The legacy `normalized` count represented accepted output, not semantic quality. | Add `semantically_normalized` and clarify the legacy field's meaning. |

## 11. Performance and security improvements

- The input reader now bounds its application-level line buffer to the configured
  maximum plus two characters; it no longer allocates a complete oversized
  physical line before truncating it.
- The default configured limit remains 16 Mi characters, so operators should
  lower it for environments with tighter memory budgets.
- Deduplication now performs a lookup and later an insert when enabled. No
  throughput claim was made; this path should be benchmarked with realistic
  dedup-enabled workloads.
- Existing protections include `defusedxml`, `yaml.safe_load`, raw-payload
  preservation, quarantine, and network-disabled Docker Compose.
- Raw events and quarantine remain unredacted. The Dockerfile does not set a
  non-root user, and retention recursively deletes older files under configured
  artifact directories. These require explicit deployment/privacy policy and
  should be reviewed before handling sensitive production logs.
- The previous benchmark snapshot (2026-11-06) measured approximately 949.6
  records/second and 44 MB peak working set for 32,000 records, but all records
  were `parsed_unmapped`. It is a historical baseline, not a result of this
  enhancement.

## 12. Remaining issues and known limitations

- Source-specific semantic parsing for the actual production logs remains the
  highest-priority gap. The benchmark's 0/32,000 normalized result has not been
  changed by generic JSON support.
- Generic aliases are deliberately conservative; nested or source-specific
  fields still need explicit mappings.
- Deduplication and JSONL output are not one atomic transaction. The fix avoids
  skipping a line when processing fails before output handling, but does not
  promise exactly-once behavior across abrupt machine failure.
- Multi-line events such as stack traces are not joined.
- Input is file/folder based and serial. No streaming service, distributed
  backpressure, access control, or external sink is implemented.
- Redaction/encryption and container least-privilege settings are not included.
- No `.github/workflows` CI configuration was found during this review.
- The prior benchmark used a small 32,000-record workload; large-scale memory,
  persistent dedup throughput, and long-duration behavior need measurement.

## 13. Final project status and readiness assessment

ULPF is a useful **offline ingestion prototype** with good preservation,
quarantine, resume, and test foundations. This enhancement improves generic JSON
utility, prevents a reproducible interrupted-dedup data-loss case, clarifies
quality reporting, and enforces the advertised per-line memory bound.

It is **not yet industry-ready for arbitrary production logs**. The principal
gate is demonstrated semantic accuracy on explicitly supported real-world
sources, followed by privacy/deployment hardening and scale testing. The
implementation should be described as a reliable preprocessing baseline, not
as a universally accurate parser.

## 14. Recommended next steps

1. Select the first two or three real log sources to support.
2. Collect representative, appropriately sanitized examples and define the
   required common fields for each.
3. Add source mappings and golden tests; gate changes on per-field precision,
   recall, coverage, quarantine rate, and raw-payload preservation.
4. Decide whether raw payloads may be retained, and define redaction and
   retention requirements before adding privacy controls.
5. Define deployment expectations (local CLI, container, or service) before
   changing packaging, container users, or adding sinks.
6. Rerun performance and reliability benchmarks on representative larger data,
   including persistent deduplication and interruption/recovery.
