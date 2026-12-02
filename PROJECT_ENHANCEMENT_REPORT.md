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
6. **Production source requirements were initially undefined.** The next source
   work was blocked until target formats were selected. The user subsequently
   prioritized Linux/OpenSSH syslog, authentication JSON, and CSV firewall
   records; those sources now have focused support or end-to-end mapping tests.

## 3. Prioritized enhancement roadmap

Complexity estimates are relative and assume the current offline CLI architecture.

| Priority / feature | What it does and why it matters | Real-world value | Likely files | Complexity | Validation |
|---|---|---|---|---|---|
| **Done: generic JSON extraction and truthful quality** | Promote compatible common JSON aliases; keep unknown or invalid values in `unmapped`; label records with no mapped fields `parsed_unmapped`. | Common JSON sources become useful without sacrificing raw data or claiming unsupported normalization. | `ulpf/normalize/mapper.py`, `tests/test_unit.py`, `tests/test_integration.py` | Low-medium | Alias/type edge cases, preservation, and end-to-end quality status. |
| **Done: Linux/OpenSSH RFC3164 support** | Recognize RFC3164 records without a PRI prefix, normalize common SSH authentication outcomes, and keep RFC3164 PRI support. | Linux/OpenSSH events yield useful host, time, user, source IP/port, and allow/deny fields instead of falling through to Drain3. | `ulpf/classifier/format_detector.py`, `ulpf/parsers/native/syslog_parser.py`, `ulpf/mappings/syslog.yaml` | Medium | Parser and pipeline tests plus comparison against both 2,000-line LogHub structured `Content` references. |
| **Done: validate auth JSON and CSV firewall profiles** | Exercise the configured `auth-app` and `csv-source` mappings end-to-end. | Guards the selected JSON and CSV source contracts against regressions. | Existing `ulpf/mappings/json_app_auth.yaml`, `ulpf/mappings/csv_firewall.yaml`, integration tests | Low | Assert category and expected common fields; verify no quarantine. |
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
3. RFC3164 syslog without a PRI prefix is detected and parsed. Recognized
   OpenSSH authentication messages expose user, source IP/port, and allow/deny
   action fields.
4. The selected authentication JSON and CSV firewall source mappings are
   verified end-to-end.
5. Persistent duplicate fingerprints are checked before processing and added
   only after the line has been handled.
6. Summaries and metrics expose `semantically_normalized` separately from
   accepted events, without removing the existing `normalized` field.
7. Input lines are read in capped chunks; oversized lines are truncated and
   quarantined without first materializing the full line.

## 5. Detailed modifications

- `ulpf/normalize/mapper.py`: added conservative JSON alias value checks,
  promoted recognized JSON aliases, and corrected quality status for JSON with
  no mapped values.
- `ulpf/classifier/format_detector.py`: added detection for common unprefixed
  RFC3164 records.
- `ulpf/parsers/native/syslog_parser.py`: made the RFC3164 PRI optional, removed
  delimiter whitespace from the parsed message, and extracted selected
  OpenSSH authentication fields.
- `ulpf/mappings/syslog.yaml`: maps extracted OpenSSH action, user, source IP,
  and source port.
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
- `ulpf/classifier/format_detector.py`
- `ulpf/parsers/native/syslog_parser.py`
- `ulpf/mappings/syslog.yaml`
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
- **Selected source coverage:** Linux/OpenSSH and configured authentication JSON
  and CSV firewall examples passed end-to-end. Both 2,000-line Linux and
  2,000-line OpenSSH LogHub files were processed with 2,000 accepted,
  2,000 `semantically_normalized`, and zero quarantined records each. Parsed
  message text matched the structured `Content` reference on **4,000/4,000**
  records. The OpenSSH sample yielded source IP/user/action on 636 records and
  source port on 523; Linux yielded source IP/action on 489 records.
- **Full LogHub ingestion rerun:** all 16 datasets (32,000 lines) were run with
  event and quarantine output isolated in temporary directories, and learned
  profiles prevented from being persisted. All 32,000 records were accepted,
  5,993 were semantically normalized, and none were quarantined. Wall-clock
  throughput was 847 records/second. The remaining records were labeled
  `parsed_unmapped`; this does not establish semantic coverage for those
  datasets.
- **Regression and startup:** `uv run python -m unittest discover -s tests -v`,
  `uv run python -m compileall -q ulpf benchmarks tests`, and
  `uv run python -m ulpf --help` were run after the changes.

## 9. Test results and regression status

- Baseline before edits: **74 tests passed**.
- After the first enhancement checkpoint: **81 tests passed**.
- Final suite after selected source support: **88 tests passed**.
- Python compilation: **passed**.
- CLI help/startup: **passed**.
- `git diff --check`: **passed**.
- No dependency installation or manifest change was required for these features.

The historical benchmark harness, peak-memory measurement, and Docker build
were not rerun. The full-dataset ingestion rerun above is not directly
comparable to the historical benchmark; persistent-dedup performance under
large workloads and container permission behavior remain unmeasured.

## 10. Bugs discovered and fixes applied

| Bug | Before | Fix |
|---|---|---|
| Generic JSON quality overstatement | Unmapped JSON was labeled `normalized`. | Mark it `parsed_unmapped` unless a common or explicitly mapped field is populated. |
| Linux/OpenSSH records missed as syslog | RFC3164 records without `<PRI>` were sent to the unknown parser; extra delimiter spaces also made message text differ from structured content. | Detect optional-PRI RFC3164 and consume delimiter whitespace; 4,000/4,000 selected LogHub message contents now match the structured reference. |
| OpenSSH authentication fields unavailable | SSH authentication outcome, username, source IP, and port remained embedded only in the message. | Extract those fields for recognized sshd authentication messages and map them into the common schema. |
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
- The isolated 16-dataset ingestion rerun accepted 32,000/32,000 records, with
  5,993 semantically normalized and zero quarantined at 847 records/second.
  Its method differs from the historical benchmark and did not measure memory,
  so the throughput figures should not be treated as a direct comparison.
- On the selected 4,000-record Linux/OpenSSH workload, the updated pipeline
  accepted and semantically normalized every record with no quarantine. The
  parsed message matched the LogHub structured `Content` reference for every
  line. This is a focused parsing result, not a new throughput benchmark or a
  precision/recall score for every extracted field.

## 12. Remaining issues and known limitations

- Support has improved for the three selected source families. In the full
  16-dataset rerun, 26,007/32,000 records remained `parsed_unmapped`; the other
  LogHub datasets still need source-specific mappings and labeled validation.
- Generic aliases are deliberately conservative; nested or source-specific
  fields still need explicit mappings.
- RFC3164 timestamps lack year/timezone information; the parser preserves their
  source timestamp rather than inventing a UTC value. OpenSSH extraction covers
  recognized message forms, not every authentication message variant.
- The CSV firewall mapping assumes its configured positional four-column
  layout; it is not a general CSV schema detector.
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
utility, adds verified Linux/OpenSSH parsing, validates the selected auth JSON
and CSV mappings, prevents a reproducible interrupted-dedup data-loss case,
clarifies quality reporting, and enforces the advertised per-line memory bound.

It is **not yet industry-ready for arbitrary production logs**. The principal
gate is demonstrated semantic accuracy on explicitly supported real-world
sources, followed by privacy/deployment hardening and scale testing. The
implementation should be described as a reliable preprocessing baseline, not
as a universally accurate parser.

## 14. Recommended next steps

1. Extend the selected source profiles with representative production samples
   and field-level expected values; gate changes on precision, recall,
   coverage, quarantine rate, and raw-payload preservation.
2. Select any additional log sources to support and repeat the mapping/golden
   test process.
3. Decide whether raw payloads may be retained, and define redaction and
   retention requirements before adding privacy controls.
4. Define deployment expectations (local CLI, container, or service) before
   changing packaging, container users, or adding sinks.
5. Measure peak memory and run larger performance/reliability workloads,
   including persistent deduplication and interruption/recovery; compare only
   results captured with the same benchmark method.
