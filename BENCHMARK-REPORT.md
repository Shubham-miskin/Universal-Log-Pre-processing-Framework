# ULPF Efficiency and Quality Benchmark

Date: 2026-11-06  
Commit: `ab7f5d7`  
Workload: 16 LogHub 2k datasets, 32,000 input records

## 1. Executive summary

The current ULPF implementation is reliable as a lossless ingestion and fallback
templating pipeline, but it is not yet a high-quality semantic normalization
pipeline for the LogHub workload.

Across three isolated full-workload trials:

- Average elapsed time was **33.70 seconds** for 32,000 records.
- Average throughput was **949.6 records/second**.
- Average time per record was **1.05 ms**.
- Average measured CPU utilization was **97.5%** of one process.
- Peak working set was **43.5-44.7 MB**.
- Output size was approximately **30.65 MB**.
- No records were quarantined.
- All 74 repository unit and integration tests passed.

The important quality qualification is that all 32,000 records had quality status
`parsed_unmapped`. They were accepted and written, but none were semantically
normalized into useful common fields in this benchmark.

## 2. Environment and method

Measured environment:

- OS: Windows 11 Home Single Language, build 10.0.26200
- CPU: 12th Gen Intel Core i5-12450H
- CPU topology: 8 physical cores, 12 logical processors
- RAM: 15.68 GB visible
- Python: 3.12.14
- uv: 0.12.7
- ULPF commit: `ab7f5d7`

Each performance trial:

1. Started a fresh Python process.
2. Processed all 16 datasets in the same order.
3. Redirected events, quarantine, metrics, and manifests to a new temporary directory.
4. Used the normal `ingest_file` API.
5. Measured wall time, process CPU time, Windows peak working set, output bytes,
   parser distributions, quality statuses, and failures.

No existing event, metric, run, or benchmark result was overwritten.

## 3. Dataset statistics

Every dataset contained 2,000 records.

| Dataset | Input bytes |
|---|---:|
| OpenSSH | 225,216 |
| Linux | 216,485 |
| Apache | 171,239 |
| HDFS | 287,848 |
| Hadoop | 384,948 |
| Zookeeper | 279,891 |
| Android | 279,076 |
| Spark | 196,268 |
| Thunderbird | 325,192 |
| BGL | 317,150 |
| Proxifier | 236,962 |
| HealthApp | 187,456 |
| Mac | 319,414 |
| OpenStack | 595,119 |
| HPC | 151,178 |
| Windows | 285,433 |

Total input size was approximately 4.46 MB.

## 4. Performance results

### Trial-level results

| Trial | Time (s) | CPU time (s) | CPU utilization | Peak working set | Output bytes | Quarantined |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 33.90 | 33.05 | 97.5% | Not captured by first harness | 30,653,254 | 0 |
| 2 | 34.42 | 33.44 | 97.1% | Not captured by first harness | 30,653,254 | 0 |
| 3 | 32.78 | 32.09 | 97.9% | Not captured by first harness | 30,653,254 | 0 |

The dedicated Windows working-set measurement produced:

| Trial | Time (s) | CPU utilization | Peak working set |
|---:|---:|---:|---:|
| 1 | 32.81 | 97.9% | 43.45 MB |
| 2 | 33.45 | 97.3% | 44.54 MB |
| 3 | 33.28 | 97.7% | 44.73 MB |

Combined averages:

- Elapsed time: **33.70 seconds**
- Throughput: **949.6 records/second**
- Time per record: **1.05 ms**
- CPU utilization: **97.5%**
- Peak working set: **44.24 MB**
- Output size: **30,653,025 bytes**, approximately **958 bytes/record**

CPU utilization is process CPU time divided by wall time. It is not whole-machine
CPU utilization.

### Average time by dataset

| Dataset | Avg time (s) | Avg records/sec |
|---|---:|---:|
| OpenSSH | 2.147 | 932 |
| Linux | 1.927 | 1,037 |
| Apache | 1.927 | 1,040 |
| HDFS | 2.047 | 982 |
| Hadoop | 2.163 | 926 |
| Zookeeper | 2.077 | 968 |
| Android | 2.100 | 957 |
| Spark | 1.927 | 1,038 |
| Thunderbird | 2.160 | 927 |
| BGL | 2.237 | 895 |
| Proxifier | 2.113 | 949 |
| HealthApp | 1.613 | 1,239 |
| Mac | 2.460 | 815 |
| OpenStack | 2.557 | 783 |
| HPC | 1.953 | 1,026 |
| Windows | 2.077 | 966 |

OpenStack and Mac were the slowest datasets. HealthApp was the fastest.

## 5. Parser distribution and consistency

Across all 32,000 records:

- Drain3: **29,036 records, 90.7%**
- Delimited parser: **2,964 records, 9.3%**
- Key-value parser: **0**
- Other native parsers: **0**

Dataset consistency:

- 10 datasets used Drain3 for every record.
- HealthApp used the delimited parser for every record.
- Android, Hadoop, Zookeeper, Mac, and Windows used mixed Drain3/delimited
  selection.

Parser distribution is not treated as accuracy. It only describes routing.
Representative sample verification was performed at the first, middle, and last
record of every dataset:

- 48 samples were inspected in total.
- All samples were `parsed_unmapped`.
- The parser reproduced the structured `Content` exactly for all three OpenSSH
  and all three Windows samples.
- Proxifier matched two of three samples.
- The remaining sampled datasets generally retained a message, but it did not
  exactly match the structured `Content` field, usually because the header or
  other source text remained attached.
- No sampled record populated meaningful normalized timestamp, IP, port,
  protocol, user, or hostname fields.

This shows that Drain3 is preserving and grouping text, but not reliably
extracting the semantic fields represented in the LogHub ground truth.

The repository's separate Drain3 grouping benchmark produced these average
template-grouping scores across the same 16 datasets:

| Configuration | Average grouping accuracy |
|---|---:|
| Old `nothing` configuration | 0.318 |
| Current default profile | 0.701 |
| Learned profile | 0.754 |
| Message-only ceiling reference | 0.815 |

These are useful Drain3 clustering measurements, not end-to-end parser accuracy.
They do not measure format selection, field extraction, normalization, or
preservation.

## 6. Normalization quality

### Measured results

| Metric | Result |
|---|---:|
| Raw payload preserved positionally against input | 32,000 / 32,000 |
| Quarantined records | 0 |
| Quality status `parsed_unmapped` | 32,000 / 32,000 |
| Quality status `normalized` | 0 / 32,000 |
| Timestamp fields populated | 0 |
| Severity fields populated meaningfully | 0 |
| Source/destination IP fields populated | 0 |
| Port/protocol fields populated | 0 |
| User/hostname fields populated | 0 |

The records are therefore retained safely, but the benchmark does not demonstrate
successful common-schema extraction.

The LogHub structured CSV files were used as expected-content references for
representative samples. This is a content-completeness comparison, not a claim
that every LogHub `Content` field maps directly to the ULPF `message` field.

## 7. Reliability results

All isolated reliability scenarios completed successfully:

| Scenario | Result |
|---|---|
| Empty file | Passed; 0 records, no quarantine |
| Malformed text/invalid JSON | Passed; records retained instead of silently dropped |
| 10,000-line large input | Passed; 10,000 records processed in 9.399 seconds |
| Valid gzip input | Passed |
| Corrupt gzip input | Passed; raised `BadGzipFile` |
| In-file duplicate detection | Passed; one duplicate skipped |
| Minimum-free-space guard | Passed; raised `OSError` |
| Output path/file conflict | Passed; raised `FileExistsError` |
| Interrupted ingestion manifest | Passed by integration tests |
| Checkpoint preservation and resume | Passed by integration tests |
| Full unit/integration suite | Passed; 74 tests |

The malformed-input result is worth noting: malformed lines are often accepted as
unknown text and sent through Drain3 rather than quarantined. This is safe for
retention, but it may be too permissive for strict validation workflows.

Permission-denial behavior was not tested by changing permissions on repository
paths. A controlled output path conflict was tested instead. Windows ACL behavior
varies by environment, so a true permission-denied test should be run in a
dedicated disposable directory with appropriate ACLs.

Interrupted processing was validated through the existing test suite using a
controlled `KeyboardInterrupt`; an external process kill was not used.

## 8. Bottlenecks and observations

1. **Drain3 fallback dominates the workload.**  
   Approximately 91% of records use Drain3.

2. **The pipeline is CPU-bound in this configuration.**  
   Process CPU utilization is approximately 97.5% of one process.

3. **Semantic extraction is the principal quality bottleneck.**  
   Accepted records remain `parsed_unmapped`, and common fields are empty.

4. **Parser selection is too conservative or poorly ordered for LogHub.**  
   The key-value parser was never selected in the full workload.

5. **Output expansion is substantial.**  
   Approximately 4.46 MB of input produced 30.65 MB of JSONL output, about
   6.9 times the input size. This is expected from repeated raw payloads and
   parser metadata, but should be considered for storage planning.

6. **No memory pressure was observed at this workload size.**  
   Peak working set remained approximately 44 MB, but larger files and more
   Drain3 clusters should be measured separately.

## 9. Recommendations

### Highest priority

1. Add source-specific profiles and mappings for the 16 LogHub datasets.
2. Repair key-value and delimited parser selection before invoking Drain3.
3. Add a benchmark metric for meaningful normalized-field precision and recall.
4. Keep `parsed_unmapped` distinct from semantically `normalized`.
5. Calibrate parser confidence against structured LogHub ground truth.

### Performance

1. Profile Drain3 template mining and cluster growth.
2. Avoid repeated work during profile learning and ingestion where possible.
3. Measure throughput with and without enrichment and output writing to isolate
   the dominant cost.
4. Add a larger-file memory benchmark before making streaming or rotation claims.

### Reliability and observability

1. Add explicit strict-validation mode for malformed records.
2. Add common-field counts for every parser and quality status.
3. Add automated raw-payload and expected-field regression checks to CI.
4. Add a controlled Windows ACL test in a disposable environment.

## 10. Conclusion

The current implementation establishes a reproducible and reliable baseline:
records are processed, retained, enriched where possible, and not silently lost.
The framework is operationally sound for ingestion and unknown-log preservation.

The benchmark does not support a claim of high parsing or normalization accuracy
for the LogHub workload. The next measurable milestone should be increasing the
share of records with correct common fields while preserving the current
zero-loss and quarantine guarantees.
