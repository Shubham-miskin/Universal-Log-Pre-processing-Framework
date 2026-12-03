# Universal Log Pre-processing Framework (ULPF)

ULPF is a Python command-line framework for ingesting log files, parsing common
structured formats, mapping records into a shared event schema, enriching them,
and writing JSON Lines (JSONL) output. Its main goal is to make heterogeneous
logs easier to process without discarding the original record: fields that are
not mapped are retained, and records that fail processing are quarantined for
inspection and retry.

ULPF is an ingestion and preprocessing framework, not a SIEM, alerting engine,
or guarantee that every accepted record has been semantically interpreted.

Repository: [Shubham-miskin/Universal-Log-Pre-processing-Framework](https://github.com/Shubham-miskin/Universal-Log-Pre-processing-Framework).

## 1. Project overview

Different products encode similar events in different layouts. ULPF routes each
input line through a format-specific parser or an unknown-log fallback, maps
recognized fields to a common schema, and writes one event record per line.
The output includes the original decoded input text, mapped fields, any
unmapped parsed fields, parser and processing metadata, and enrichment.

Successful writing does not by itself prove that the event's meaning was
correctly extracted. ULPF keeps parsing, mapping, and ground-truth semantic
validation as separate concepts.

## 2. Key features

- **Format detection and native parsing** for the supported formats below.
- **Common event mapping** with source-specific YAML mappings and a Pydantic
  event schema.
- **Unmapped-field retention** for parsed source fields that have no common
  schema mapping.
- **Drain3 fallback and source profiles** for unknown or unstructured lines.
- **Enrichment** with IP-scope classification, optional local GeoIP country
  lookup, severity labels, and keyword-based MITRE ATT&CK tags.
- **Quarantine and reprocessing** so failed records can be retried after a
  mapping or source configuration is corrected.
- **Opt-in duplicate detection**, including a persistent SQLite fingerprint
  index.
- **Checkpoints, run manifests, and JSON metrics** for resumable or observable
  file ingestion.
- **Output rotation, optional source/date partitioning, retention cleanup, and
  a minimum-free-space check.**
- **Offline-capable Docker Compose setup** with the container network disabled.

## 3. Architecture

```mermaid
flowchart TD
    A[Log file or folder] --> B[Read lines; identify source]
    B --> C{Configured format?}
    C -->|Yes| D[Configured native parser]
    C -->|No| E[Format classifier and parser selection]
    E --> F{Recognized structured format?}
    F -->|Yes| G[Native parser]
    F -->|No| H[Drain3 fallback / learned profile]
    D --> I[Source mapping and common event schema]
    G --> I
    H --> I
    I --> J[Validation and enrichment]
    J -->|Successful event or control| K[Events JSONL]
    D -->|Parse or processing failure| L[Quarantine JSONL]
    G -->|Parse or processing failure| L
    H -->|Parse or processing failure| L
    I -->|Mapping or processing failure| L
    L --> M[Reprocess after fixing configuration]
    B -. optional .-> N[Deduplication / checkpoint / metrics / manifest]
    K --> O[Rotate or partition output, if enabled]
```

Each nonblank input line is handled as one record. Blank lines are skipped;
multi-line events such as stack traces are not joined.

## 4. Supported log formats

Support means that ULPF has a parser or handling path for the listed shape; it
does not imply support for every vendor extension or a guarantee of correct
field extraction for arbitrary input.

| Format / shape | Current support and limits |
|---|---|
| CEF and LEEF | Native parsers with format mappings. Vendor-specific extensions still depend on the input fields and mappings. |
| JSON | Native parsing. Without a source-specific mapping, fields are retained under `unmapped`; compatible common aliases may be promoted. |
| CSV, TSV, and pipe-delimited | CSV and structurally stable, header-based delimited records are supported. Header/control lines establish column names; inconsistent column counts fail parsing. Arbitrary delimiter layouts are not guaranteed. |
| Zeek TSV | Header-based Zeek records with `#fields` and `#types` are supported. Connection and DNS fields are parsed; not every Zeek field has a dedicated normalized field. DNS flags, transaction metadata, answers, and TTLs may remain under `unmapped`. |
| Whitespace-separated key/value | Supported for structured assignments such as common firewall records; this is not a general parser for arbitrary prose. |
| Syslog | RFC 5424 and RFC 3164, including common RFC 3164 records without a PRI prefix. Verified OpenSSH Accepted/Failed, Invalid user, and PAM authentication-failure messages expose selected authentication fields. |
| Nginx and Apache access logs | Standard Common and Combined layouts. Custom Nginx `log_format` layouts are not supported. Common format may omit referrer/user-agent; a `-` response size is represented as null, not as a byte count. |
| Windows Event XML | Standard Windows Event records with a `System` element; named `EventData`, structured `UserData`, and additional XML structures are retained in `windows_event`. Event IDs are not interpreted as authentication outcomes. |
| Other XML | A generic XML parser exists, but arbitrary XML is not end-to-end normalized by default because it has no default mapping. |
| Unknown/unstructured text | Drain3 fallback preserves the original message and can use a learned per-source profile. It is not a semantic parser and may leave common fields empty. |

File ingestion accepts `.log`, `.txt`, and `.gz` files. For folder input,
ULPF processes supported log files directly in that folder; it does not
recursively walk subfolders.

## 5. How it works

1. ULPF reads a file or files and assigns a source name (the file stem by
   default).
2. Source configuration can force a parser; otherwise ULPF classifies the line
   and selects a native parser when it recognizes a supported structure.
3. If no structured parser applies, the line can use the Drain3 fallback.
4. Parsed fields are mapped to the common event schema. Source fields without a
   safe mapping stay in `unmapped`.
5. The event is validated and enriched. Failures are written to quarantine
   rather than silently discarded.
6. Successful events are written as JSONL. Checkpoints, deduplication,
   manifests, metrics, and output partitioning are optional.

The common schema includes timestamps, category, activity, severity, action,
message, authentication and HTTP fields, DNS fields, Windows Event details,
network endpoints, protocol, user, hostname, and unmapped fields. See
[`ulpf/normalize/schema.py`](ulpf/normalize/schema.py).

## 6. Installation

Requirements:

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Docker and Docker Compose only if using the container workflow

If you are new to the project:

1. Install Python 3.12 or newer from [python.org](https://www.python.org/downloads/).
   On Windows, enable the Python launcher or add Python to `PATH`.
2. Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and
   open a new PowerShell window.
3. Clone the repository and change into its root directory. The commands below
   assume the current directory contains `pyproject.toml` and `uv.lock`.
4. Confirm the tools are available, then install the locked project dependencies:

```powershell
git clone https://github.com/Shubham-miskin/Universal-Log-Pre-processing-Framework.git
Set-Location Universal-Log-Pre-processing-Framework
py --version
uv --version
uv sync --locked
uv run python -m ulpf --help
```

The lockfile is [`uv.lock`](uv.lock). Paths for configuration and generated
data are relative to the repository's current working directory, so run ULPF
from the repository root unless you have deliberately arranged those paths.

## 7. Quick start

Process one file:

```powershell
uv run python -m ulpf ingest `
  --path data\loghub\Linux_2k.log `
  --source linux-test
```

Omit `--source` to use the file name without its extension. Process supported
log files in a folder:

```powershell
uv run python -m ulpf ingest --path path\to\logs
```

Enable duplicate detection and a resumable checkpoint:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --deduplicate `
  --checkpoint data\checkpoints\run.json
```

Write machine-readable per-input metrics:

```powershell
uv run python -m ulpf ingest `
  --path path\to\logs `
  --metrics-dir data\metrics
```

Learn a profile for an unknown source from sample lines:

```powershell
uv run python -m ulpf learn `
  --source my-application `
  --file path\to\sample.log
```

Retry quarantined records after fixing their source configuration or mapping:

```powershell
uv run python -m ulpf reprocess --max-retries 3
```

See command-specific options with `uv run python -m ulpf ingest --help`,
`uv run python -m ulpf learn --help`, or
`uv run python -m ulpf reprocess --help`.

## 8. Configuration

### Source configuration

Edit [`ulpf/sources.yaml`](ulpf/sources.yaml) to force a parser or select a
mapping for a named source:

```yaml
sources:
  auth-app:
    format: json
    mapping: json_app_auth
  linux-syslog:
    format: syslog
```

- `format` forces that parser and skips automatic classification.
- `mapping` selects a YAML mapping file under `ulpf/mappings/`, without the
  `.yaml` extension.
- `header_regex` can define a source-specific leading-header pattern for
  unknown-log handling; it takes precedence over a learned profile.
- Sources not listed use automatic classification and the mapping associated
  with the detected format.

### Field mappings

Mappings specify `source_format`, a default `category`, and source-field to
normalized-field paths. For example, the configured authentication mapping is:

```yaml
source_format: json
category: authentication

fields:
  user: fields.user.name
  src_ip: fields.ip
  activity: fields.event
  auth_outcome: fields.outcome
  auth_method: fields.method
  auth_service: fields.service
```

For this mapping, authentication outcome is promoted only from an explicit
supported `outcome` value (`success`, `successful`, `succeeded`, `failure`, or
`failed`). An event name such as `login_failed` alone does not establish an
outcome. Unsupported values remain under `unmapped`.

Generic JSON uses [`ulpf/mappings/json.yaml`](ulpf/mappings/json.yaml), which
retains fields under `unmapped` unless a compatible common alias is recognized.
See the other YAML files in [`ulpf/mappings/`](ulpf/mappings/) for format and
source-specific mappings.

## 9. Output examples

Example input (an OpenSSH authentication message):

```text
Dec 10 06:55:46 LabSZ sshd[24200]: Accepted password for alice from 10.0.0.5 port 22 ssh2
```

Illustrative normalized-field projection (not the complete serialized event):

```json
{
  "time": "Dec 10 06:55:46",
  "category": "system",
  "activity": "sshd[24200]",
  "message": "Accepted password for alice from 10.0.0.5 port 22 ssh2",
  "action": "allowed",
  "auth_outcome": "success",
  "auth_method": "password",
  "auth_service": "sshd",
  "user": "alice",
  "src_ip": "10.0.0.5",
  "src_port": 22
}
```

Each successful output line is a JSON object in a `.jsonl` file. The full
record also contains identifiers, source and parser metadata, `raw_payload`,
quality/processing state, `unmapped` when applicable, and an `enrichment`
object. Standard output is stored under `data/events/` as a UTC-date file;
quarantine and retry records are stored under `data/quarantine/`. Learned
profiles are stored under `data/profiles/`.

By default, ingesting a file again appends new event records with new IDs.
Deduplication is opt-in. Invalid UTF-8 bytes are replaced while reading.
Oversized nonblank lines are truncated to the configured maximum and
quarantined with an explicit reason.

## 10. Quality and testing

Run the unit and integration suite:

```powershell
uv run python -m pytest -q
```

The latest local run on Windows completed with 125 passed, 4 skipped, and 11
subtests passed. The skipped tests require POSIX file modes or symlink
privileges not available in that environment.

Run the hand-labeled field-quality evaluator:

```powershell
uv run python -m benchmarks.quality_evaluator
```

The evaluator writes `quality-reports\field_accuracy.json` and
`quality-reports\field_accuracy.md`. The checked-in report currently records
36 labeled fixtures (32 field-evaluated records and 4 controls):

| Metric | Result in checked-in fixture report |
|---|---:|
| Generic common-field required precision / recall | 100.00% / 100.00% |
| Source-specific required precision / recall | 100.00% / 97.73% |
| Exact value accuracy among emitted required fields | 100.00% |
| Parser identification | 36 / 36 (100.00%) |
| Raw payload preservation | 36 / 36 (100.00%) |
| Expected-unmapped fixture preservation | 14 / 14 (100.00%) |
| Semantically validated fixtures | 23 |
| Failed fixture checks | 0 / 36 |

These are field-level measurements against the checked-in, hand-labeled
fixtures only; they are not estimates of accuracy on arbitrary production
logs. The remaining source-specific recall gaps include a DNS response-code
extraction miss and an HTTP response-size field declared null. The evaluator
counts declared-null required values as recall misses, even though projecting
the expected null can satisfy the HTTP semantic-validation assertion. A zero
failed-fixture count does not mean all fixtures were semantically validated:
only 23 of 36 passed the separate semantic-validation criteria; 4 controls are
excluded from field metrics. Optional-field extraction is reported separately
from required-field precision and recall. Full per-field and per-source results
are in the
[field accuracy report](quality-reports/field_accuracy.md).

The separate archived
[LogHub benchmark report](BENCHMARK-REPORT.md) covers a 32,000-record run
against commit `ab7f5d7`. In that run, throughput averaged 949.6 records/s,
but all records were `parsed_unmapped`; it is evidence about that historical
workload and configuration, not a current normalization-accuracy claim.

Compile the Python packages and tests:

```powershell
uv run python -m compileall -q ulpf benchmarks tests
```

## 11. Docker usage

Build the image and inspect the CLI:

```powershell
docker compose build
docker compose run --rm ulpf --help
```

Process a file:

```powershell
docker compose run --rm ulpf ingest `
  --path data/loghub/Linux_2k.log `
  --source linux-compose
```

Compose mounts the host `data` directory and source/mapping configuration. The
service uses `network_mode: "none"`; processing must not depend on network
access. GeoIP enrichment is skipped unless a local
`data/GeoLite2-Country.mmdb` database is available. The image runs as UID
10001, drops Linux capabilities, and has a read-only root filesystem. On Linux
hosts, ensure the bind-mounted `data` directory is writable by UID 10001.

The container setup is for offline file processing, not a network service or
streaming collector. Docker must be installed separately; it is not required
for local `uv` usage. The Docker build and container runtime have not been
verified as part of the current test run; treat the commands above as setup
instructions, not as a claim of a successfully tested container.

## 12. Project structure

```text
ulpf/
├── classifier/       Format classification
├── enrich/           IP scope, GeoIP, severity, MITRE enrichment
├── events/           Final JSONL event writer
├── ingestion/        File/folder input, checkpoints, dedup, metrics, manifests
├── mappings/         YAML field mappings
├── normalize/        Common event schema and mapper
├── orchestrator/     Processing pipeline and quarantine reprocessing
├── parsers/          Native parsers and Drain3 fallback/profile handling
└── quarantine/       Quarantine output
benchmarks/           Field-quality evaluator and Drain3 benchmark
tests/                Unit/integration tests and labeled fixtures
quality-reports/      Checked-in field-accuracy reports
data/                 Runtime input and generated artifacts (not source code)
```

Important configuration and project files:

- [`pyproject.toml`](pyproject.toml): package metadata, Python requirement, and
  dependency declarations.
- [`uv.lock`](uv.lock): locked dependency versions.
- [`ulpf/sources.yaml`](ulpf/sources.yaml): source parser and mapping choices.
- [`ulpf/mappings/`](ulpf/mappings/): normalization mappings.
- [`docker-compose.yml`](docker-compose.yml) and [`Dockerfile`](Dockerfile):
  offline container configuration.

## 13. Limitations and unverified behavior

- One physical input line is one record; multiline messages are not assembled.
- Drain3 groups unknown text but does not guarantee semantic field extraction.
- An event written successfully is not necessarily semantically validated.
  Normal ingestion does not have ground-truth labels; `mapped` only means a
  non-message common field was populated.
- Arbitrary custom Nginx formats, all vendor-specific CEF/LEEF extensions, and
  every possible CSV/TSV layout are not guaranteed.
- Arbitrary XML does not have a default end-to-end mapping. Windows Event IDs
  are preserved, not assigned inferred meanings.
- Some Zeek DNS fields are retained only in `unmapped`; source-specific DNS
  semantic extraction is incomplete.
- A `-` HTTP response-size marker does not provide a byte count. When the
  parser and mapping explicitly project it as null, the quality evaluator can
  accept that expected-null value for HTTP semantic validation.
- Generic JSON fields without compatible aliases remain in `unmapped`; custom
  sources need explicit mappings for reliable normalized output.
- Invalid UTF-8 is replaced, and oversized lines are truncated before being
  quarantined; these cases do not preserve the original raw bytes verbatim.
- The fixture metrics do not establish population-wide or production accuracy.
  The archived LogHub benchmark specifically showed that its tested workload
  was retained but not semantically normalized.
- Docker image build and container execution are not verified by the current
  local test results.

## 14. Roadmap and contributing

Potential next steps, based on the current gaps, are to expand source-specific
field mappings, improve semantic extraction for Zeek DNS and HTTP access logs,
and add labeled fixtures for additional real-world variants. Any accuracy
improvement should be demonstrated with the field-quality evaluator rather
than parser selection or throughput alone.

Contributions should include a focused change, tests for changed behavior, and
updated labeled fixtures when they make a field-accuracy claim. For a new log
source, include representative sanitized examples, document unsupported
variants, and add or update the relevant mapping under `ulpf/mappings/`.
Run the unit/integration suite and quality evaluator before submitting a
change. No separate contribution guide is currently present.
