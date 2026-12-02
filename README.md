# Universal Log Pre-processing Framework

ULPF is a Python framework for ingesting logs, parsing multiple formats, normalizing
events into one schema, enriching them, and writing one lossless event output.

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Docker and Docker Compose (optional)

The project uses `uv.lock` to pin dependencies. Run commands from the repository
root because data and configuration paths are relative to the current directory.

## Setup

Install the locked environment:

```powershell
uv sync --locked
```

Check that the CLI is available:

```powershell
uv run python -m ulpf --help
```

The main commands are:

```text
ingest     Process a log file or folder
learn      Learn a profile for an unknown log source
reprocess  Retry quarantined events
```

## Processing flow

Each non-empty input line follows this flow:

```text
Input line
  -> event ID and raw payload
  -> format configuration or automatic classification
  -> native parser or Drain3 fallback
  -> normalized Pydantic event
  -> enrichment
  -> events (normalized + enriched)
```

If parsing, normalization, or enrichment fails, the raw event is also written to
Quarantine instead of being discarded.

Supported native formats:

- CEF
- LEEF
- JSON
- Zeek tab-separated logs with `#fields` and `#types` headers
- whitespace-separated key-value logs such as FortiGate
- previously unknown header-based TSV, CSV, and pipe-delimited records
- Syslog RFC 5424 and RFC 3164, including common RFC 3164 lines without a PRI
  prefix; recognized OpenSSH authentication messages expose user, source IP/port,
  and allow/deny action fields
- CSV
- XML

Unknown formats are processed by Drain3. The parser keeps the original header and
message separately and uses a per-source Drain3 miner. Profiles can be learned from
sample lines when a source has an unfamiliar header.

Drain3 is a fallback for genuinely unstructured lines. Structured Zeek records are
parsed from their headers and key-value records are parsed from their assignments
before any fallback is considered. Header-based delimited records are also inferred
when their delimiter and column structure are stable.

JSON sources without a source-specific mapping use the generic
[`ulpf/mappings/json.yaml`](ulpf/mappings/json.yaml). Their fields are accepted and
preserved under `unmapped`. Recognized common aliases for timestamps, IP addresses,
ports, protocols, actions, hostnames, and users are promoted when their values have
compatible types. Unrecognized or incompatible values remain in `unmapped`; records
with no safely mapped fields are labeled `parsed_unmapped`. Source-specific mappings
remain available to promote source-specific fields and set categories.

## Ingest a log file

Process one file:

```powershell
uv run python -m ulpf ingest `
  --path data\loghub\Linux_2k.log `
  --source linux-test
```

If `--source` is omitted, the file name without its extension is used:

```powershell
uv run python -m ulpf ingest --path path\to\application.log
```

Process every `.log` and `.txt` file directly inside a folder:

```powershell
uv run python -m ulpf ingest --path path\to\logs
```

The ingestion summary reports:

- Number of processed and skipped blank lines
- Accepted, semantically normalized, and quarantined counts
- Detected formats
- Common quarantine reasons
- Duplicate records skipped when `--deduplicate` is enabled
- Processing time and lines per second
- Input bytes, run ID, and output files

The `normalized` summary field is retained as a backward-compatible alias for
`accepted`; `semantically_normalized` counts only records whose quality status is
`normalized`. This keeps successful parsing/writing distinct from semantic field
extraction.

Important behavior:

- Ingesting the same file twice writes new event records with new IDs.
- One input line is one event. Multi-line events such as stack traces are not
  joined.
- Invalid UTF-8 bytes are replaced while reading.

Input reliability options:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --max-line-length 16777216 `
  --deduplicate `
  --checkpoint data\checkpoints\run.json
```

`.log`, `.txt`, and `.gz` files are supported. Oversized non-blank lines are
truncated to the configured limit and quarantined with an explicit reason.
Duplicate detection is opt-in and applies within each file; the default remains
append-only for backward compatibility. Checkpoints are validated against the
input path, size, modification time, and source name, and removed after
successful completion.

Use `--deduplicate --dedup-index` to persist duplicate fingerprints across
separate runs.
Fingerprints are added after a non-duplicate line has been processed and written
to its event or quarantine output, so an interruption before handling a line
does not make the next run silently skip it.
Use `--output-max-records` or `--output-max-bytes` to rotate event JSONL files.
When `--manifest-dir` is supplied, ULPF writes an atomic JSON run manifest with
the input identity and processing summary.

Run manifests use `completed` for successful ingestion, `failed` when an input,
parser, or output error is raised, and `interrupted` when ingestion is stopped
with Ctrl+C. Failed and interrupted runs retain the original error and, when
checkpointing is enabled, the checkpoint path and last saved line so the run
can be investigated or resumed.

For automation, enable machine-readable metrics:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --metrics-dir data\metrics
```

ULPF writes one atomic JSON document per input file. It includes the run status,
input size, record counts, parser and format distributions, quality statuses,
common-field counts, quarantine reasons, throughput, and output files. Metrics
are opt-in; the existing console summary and event output are unchanged.

To organize event output by source and UTC date, opt in to partitioning:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --partition-output
```

Partitioned output uses:

```text
data/events/source=<source>/date=<YYYY-MM-DD>/
```

Without `--partition-output`, events continue to use the existing flat daily
JSONL layout.

Retention and disk checks are opt-in:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --retention-days 30 `
  --min-free-bytes 1073741824
```

`--retention-days` removes files older than the specified age from configured
ULPF artifact directories (events, quarantine, manifests, metrics, and the
configured checkpoint directory). It never removes input files or follows
symlinks. `--min-free-bytes` checks the filesystem containing the input before
processing and fails clearly when free space is below the threshold. Both
options are disabled by default.

## Learn an unknown source profile

For an unknown-format source, provide at least 100 sample lines. The learner uses
up to 200 non-empty lines and stores the profile in `data\profiles`:

```powershell
uv run python -m ulpf learn `
  --source my-application `
  --file path\to\sample.log
```

A learned profile records the number of common leading words to cut, along with
the Drain3 settings. Ingestion automatically learns a profile when most sample
lines are unknown and no profile already exists.

For exact control, add a `header_regex` to the source entry in
[`ulpf/sources.yaml`](ulpf/sources.yaml). A configured regex takes precedence over
a learned profile.

## Source configuration

Source settings are defined in [`ulpf/sources.yaml`](ulpf/sources.yaml):

```yaml
sources:
  auth-app:
    format: json
    mapping: json_app_auth
```

- `format` forces a parser and skips automatic classification.
- `mapping` selects a YAML mapping in `ulpf/mappings`.
- `header_regex` optionally overrides unknown-log profile cutting.

Sources not listed in the file use automatic format classification and the default
mapping for the detected format.

## Output

Each successful event is written once as a UTC-date JSONL file:

```text
data/
├── events/       Original payload + normalized fields + enrichment
├── quarantine/   Failed events and retry records
└── profiles/    Learned unknown-source profiles
```

The `events` record contains the original `raw_payload`, normalized common fields,
unmapped source fields, and enrichment. This avoids duplicate intermediate copies while preserving the original event for
audit and reprocessing.
Enrichment currently includes IP scope classification, optional GeoIP country
lookup, severity labels, and keyword-based MITRE ATT&CK tags.

Each event also records `parser_name`, `parser_confidence`, `quality_status`, and
`parser_evidence`, and `record_type`. Quality statuses include `normalized` for semantic events,
`control` for source metadata such as Zeek `#close`, `parsed_unmapped` for Drain3
fallback records, and `quarantined` for failures.

File ingestion uses a buffered event writer so large inputs do not reopen the output
file for every record. Direct `process_line` callers can continue using the
backward-compatible single-record writer.

## Reprocess quarantined events

After correcting a source configuration or adding a mapping, retry unresolved
quarantine records:

```powershell
uv run python -m ulpf reprocess --max-retries 3
```

Successful retries are written to `events` using the original event ID and
recorded in `data\quarantine\resolved.jsonl`. Events that still fail remain
available for later retries until the retry limit is reached.

## Run the benchmark

The Drain3 benchmark evaluates 16 Loghub datasets:

```powershell
uv run python -m benchmarks.drain3_benchmark
```

Run it as a module, not as a script, so package imports work correctly.

The benchmark compares:

- `nothing`: old full-line configuration
- `default`: tolerant Drain3 settings without a learned cut
- `learned`: profile cut learned from the first 200 lines
- `ceiling`: known message text used as an upper reference

The benchmark expects these files under `data\loghub`:

```text
Dataset_2k.log
Dataset_2k.log_structured.csv
```

The benchmark output is grouping accuracy from `0.0` to `1.0`; higher is better.

## Run tests

Run the unit and integration test suite:

```powershell
uv run python -m unittest discover -s tests -v
```

The tests cover classification, JSON parsing, unknown-log profile behavior,
normalization, pipeline output, and quarantine handling.

Compile all Python sources and tests:

```powershell
uv run python -m compileall -q ulpf benchmarks tests
```

## Docker

Build the image:

```powershell
docker compose build
```

Show the container CLI:

```powershell
docker compose run --rm ulpf --help
```

Process a log file:

```powershell
docker compose run --rm ulpf ingest `
  --path data/loghub/Linux_2k.log `
  --source linux-compose
```

The Compose service mounts the host `data` directory and configuration files into
the container. It uses `network_mode: "none"` for offline processing.

Check containers:

```powershell
docker compose ps
docker ps -a
```

Stop a long-running Compose service:

```powershell
docker compose stop
```

## Project layout

```text
ulpf/
├── classifier/   Format detection
├── enrich/       GeoIP, IP scope, and MITRE enrichment
├── events/       Final lossless event writer
├── ingestion/    File and folder ingestion
├── mappings/     YAML normalization mappings
├── normalize/    Common event schema and mapper
├── orchestrator/ Pipeline and quarantine reprocessing
├── parsers/      Native parsers and Drain3 unknown-log handling
└── quarantine/   Failed event writer
```
