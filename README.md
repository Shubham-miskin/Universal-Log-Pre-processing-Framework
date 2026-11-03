# Universal Log Pre-processing Framework

ULPF is a Python framework for ingesting logs, parsing multiple formats, normalizing
events into one schema, enriching them, and writing Bronze, Silver, Gold, and
Quarantine outputs.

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
export     Convert JSONL output to Parquet
```

## Processing flow

Each non-empty input line follows this flow:

```text
Input line
  -> Bronze (raw event)
  -> format configuration or automatic classification
  -> native parser or Drain3 fallback
  -> normalized Pydantic event
  -> enrichment
  -> Silver and Gold
```

If parsing, normalization, or enrichment fails, the raw event is also written to
Quarantine instead of being discarded.

Supported native formats:

- CEF
- LEEF
- JSON
- Syslog RFC 5424 and RFC 3164
- CSV
- XML

Unknown formats are processed by Drain3. The parser keeps the original header and
message separately and uses a per-source Drain3 miner. Profiles can be learned from
sample lines when a source has an unfamiliar header.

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
- Normalized and quarantined counts
- Detected formats
- Common quarantine reasons
- Processing time and lines per second

Important behavior:

- Bronze is append-only; ingesting the same file twice writes duplicate input
  events with new IDs.
- One input line is one event. Multi-line events such as stack traces are not
  joined.
- Invalid UTF-8 bytes are replaced while reading.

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

## Output layers

Runtime output is written as one UTC-date JSONL file per layer:

```text
data/
├── bronze/       Raw input plus source metadata
├── silver/       Normalized events
├── gold/         Normalized events plus enrichment
├── quarantine/   Failed events and retry records
├── profiles/     Learned unknown-source profiles
└── parquet/      Exported Parquet files
```

Enrichment currently includes IP scope classification, optional GeoIP country
lookup, severity labels, and keyword-based MITRE ATT&CK tags.

## Reprocess quarantined events

After correcting a source configuration or adding a mapping, retry unresolved
quarantine records:

```powershell
uv run python -m ulpf reprocess
```

Successful retries are written to Silver and Gold using the original `bronze_id`
and recorded in `data\quarantine\resolved.jsonl`. Events that still fail remain
available for a later retry.

## Export to Parquet

Export all available Bronze, Silver, and Gold day files:

```powershell
uv run python -m ulpf export
```

Export one layer:

```powershell
uv run python -m ulpf export --layer silver
```

Export only one UTC date:

```powershell
uv run python -m ulpf export --date 2026-11-03
```

Parquet files are written using Hive-style folders:

```text
data\parquet\silver\date=2026-11-03\events.parquet
```

The exporter uses Snappy compression, writes in batches, validates row counts,
and replaces the output file only after a successful conversion.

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
normalization, pipeline output, quarantine handling, and Parquet export.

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

Export generated output:

```powershell
docker compose run --rm ulpf export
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
├── bronze/       Raw event writer
├── classifier/   Format detection
├── enrich/       GeoIP, IP scope, and MITRE enrichment
├── gold/         Enriched event writer
├── ingestion/    File and folder ingestion
├── mappings/     YAML normalization mappings
├── normalize/    Common event schema and mapper
├── orchestrator/ Pipeline and quarantine reprocessing
├── parsers/      Native parsers and Drain3 unknown-log handling
├── quarantine/   Failed event writer
├── silver/       Normalized event writer
└── sinks/        Parquet export
```
