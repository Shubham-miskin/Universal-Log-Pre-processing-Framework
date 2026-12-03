# Field-Level Quality Evaluation

Labeled fixtures: 36; field-evaluated records: 32; controls excluded: 4.

Results describe these labeled samples only; they are not estimates of accuracy across all real-world logs.

## Generic common-field required accuracy

| Metric | Result |
|---|---:|
| TP / FP / FN | 151 / 0 / 0 |
| Precision | 100.00% |
| Recall | 100.00% |
| Required-field coverage | 100.00% |
| Exact value accuracy among emitted required fields | 100.00% |

## Source-specific required accuracy

| Metric | Result |
|---|---:|
| TP / FP / FN | 86 / 0 / 2 |
| Precision | 100.00% |
| Recall | 97.73% |
| Required-field coverage | 97.73% |
| Exact value accuracy among emitted required fields | 100.00% |

## Optional-field extraction (separate from required metrics)

| Scope | Exact / present | Present / expected | Exact accuracy | Coverage | Incorrect |
|---|---:|---:|---:|---:|---:|
| Generic common | 0 / 0 | 0 / 1 | n/a | 0.00% | 0 |
| Source-specific | 16 / 16 | 16 / 16 | 100.00% | 100.00% | 0 |

## Validation and preservation

| Metric | Result |
|---|---:|
| Semantically validated fixtures | 23 |
| Parser identification accuracy | 36 / 36 (100.00%) |
| Raw payload preservation | 36 / 36 (100.00%) |
| Expected-unmapped fixtures preserved | 14 / 14 (100.00%) |
| Failed fixtures | 0 / 36 |

## Processing states

| State | Pipeline output | Evaluation result |
|---|---:|---:|
| accepted | 0 | 0 |
| parsed | 4 | 4 |
| mapped | 27 | 4 |
| semantically_validated | 0 | 23 |
| parsed_unmapped | 5 | 5 |

## Fixed semantic requirements by source family

| Source family | Required source-specific assertions |
|---|---|
| linux_syslog | process |
| openssh | outcome, username, source_address |
| authentication_json | outcome, username, source_address |
| firewall_csv | disposition, source_address |
| zeek_conn | originator_ip, responder_ip, transport_protocol |
| dns_zeek | query_name, query_type, response_code |
| http_access | method, request_uri, status_code, response_bytes |
| windows_event_xml | event_id, provider, computer, and at least one named `event_data.<name>` field |
| json_generic_invalid | none; cannot validate |
| drain3_fallback | none; cannot validate |

## Per source

| Source family | Fixtures | Generic P/R/Coverage | Source-specific P/R/Coverage | Parser matches | Semantically validated |
|---|---:|---:|---:|---:|---:|
| authentication_json | 4 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 4 / 4 | 2 |
| dns_zeek | 8 | 100.00% / 100.00% / 100.00% | 100.00% / 94.44% / 94.44% | 8 / 8 | 4 |
| drain3_fallback | 4 | n/a / n/a / n/a | n/a / n/a / n/a | 4 / 4 | 0 |
| firewall_csv | 1 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 1 / 1 | 1 |
| http_access | 4 | 100.00% / 100.00% / 100.00% | 100.00% / 93.75% / 93.75% | 4 / 4 | 4 |
| json_generic_invalid | 1 | n/a / n/a / n/a | n/a / n/a / n/a | 1 / 1 | 0 |
| linux_syslog | 1 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 1 / 1 | 1 |
| openssh | 4 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 4 / 4 | 4 |
| windows_event_xml | 6 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 6 / 6 | 6 |
| zeek_conn | 3 | 100.00% / 100.00% / 100.00% | 100.00% / 100.00% / 100.00% | 3 / 3 | 1 |

## Per-field generic common accuracy

| Field | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| action | 4 | 0 | 0 | 100.00% | 100.00% |
| activity | 14 | 0 | 0 | 100.00% | 100.00% |
| category | 27 | 0 | 0 | 100.00% | 100.00% |
| dst_ip | 7 | 0 | 0 | 100.00% | 100.00% |
| dst_port | 7 | 0 | 0 | 100.00% | 100.00% |
| hostname | 12 | 0 | 0 | 100.00% | 100.00% |
| message | 9 | 0 | 0 | 100.00% | 100.00% |
| protocol | 7 | 0 | 0 | 100.00% | 100.00% |
| severity_id | 5 | 0 | 0 | 100.00% | 100.00% |
| src_ip | 20 | 0 | 0 | 100.00% | 100.00% |
| src_port | 10 | 0 | 0 | 100.00% | 100.00% |
| time | 21 | 0 | 0 | 100.00% | 100.00% |
| user | 8 | 0 | 0 | 100.00% | 100.00% |

## Per-field source-specific accuracy

| Source family | Field | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| authentication_json | authentication_method | 0 | 0 | 0 | n/a | n/a |
| authentication_json | outcome | 2 | 0 | 0 | 100.00% | 100.00% |
| authentication_json | service_name | 0 | 0 | 0 | n/a | n/a |
| authentication_json | source_address | 4 | 0 | 0 | 100.00% | 100.00% |
| authentication_json | username | 4 | 0 | 0 | 100.00% | 100.00% |
| dns_zeek | query_name | 6 | 0 | 0 | 100.00% | 100.00% |
| dns_zeek | query_type | 6 | 0 | 0 | 100.00% | 100.00% |
| dns_zeek | response_code | 5 | 0 | 1 | 100.00% | 83.33% |
| firewall_csv | disposition | 1 | 0 | 0 | 100.00% | 100.00% |
| firewall_csv | source_address | 1 | 0 | 0 | 100.00% | 100.00% |
| http_access | method | 4 | 0 | 0 | 100.00% | 100.00% |
| http_access | referrer | 0 | 0 | 0 | n/a | n/a |
| http_access | request_uri | 4 | 0 | 0 | 100.00% | 100.00% |
| http_access | response_bytes | 3 | 0 | 1 | 100.00% | 75.00% |
| http_access | status_code | 4 | 0 | 0 | 100.00% | 100.00% |
| http_access | user_agent | 0 | 0 | 0 | n/a | n/a |
| linux_syslog | process | 1 | 0 | 0 | 100.00% | 100.00% |
| openssh | authentication_method | 0 | 0 | 0 | n/a | n/a |
| openssh | outcome | 4 | 0 | 0 | 100.00% | 100.00% |
| openssh | source_address | 4 | 0 | 0 | 100.00% | 100.00% |
| openssh | username | 4 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | computer | 6 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.BootType | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.EmptyValue | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.ExceptionCode | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.FailureReason | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.LogonType | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.ServiceName | 1 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_data.TargetUserName | 2 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | event_id | 6 | 0 | 0 | 100.00% | 100.00% |
| windows_event_xml | provider | 6 | 0 | 0 | 100.00% | 100.00% |
| zeek_conn | originator_ip | 1 | 0 | 0 | 100.00% | 100.00% |
| zeek_conn | responder_ip | 1 | 0 | 0 | 100.00% | 100.00% |
| zeek_conn | transport_protocol | 1 | 0 | 0 | 100.00% | 100.00% |

## Per-field optional extraction

| Scope | Field | Exact / present | Present / expected | Accuracy | Coverage | Incorrect |
|---|---|---:|---:|---:|---:|---:|
| Generic common | src_port | 0 / 0 | 0 / 1 | n/a | 0.00% | 0 |
| authentication_json | authentication_method | 1 / 1 | 1 / 1 | 100.00% | 100.00% | 0 |
| authentication_json | service_name | 1 / 1 | 1 / 1 | 100.00% | 100.00% | 0 |
| http_access | protocol_version | 4 / 4 | 4 / 4 | 100.00% | 100.00% | 0 |
| http_access | referrer | 2 / 2 | 2 / 2 | 100.00% | 100.00% | 0 |
| http_access | user_agent | 2 / 2 | 2 / 2 | 100.00% | 100.00% | 0 |
| openssh | authentication_method | 2 / 2 | 2 / 2 | 100.00% | 100.00% | 0 |
| openssh | service_name | 4 / 4 | 4 / 4 | 100.00% | 100.00% | 0 |

## Failed fixture details

| Fixture | Source family | Parser match | Missing source assertions | Missing source extractions |
|---|---|---|---|---|

## Evaluation rules

- Required precision = TP / (TP + FP); recall = TP / (TP + FN). A wrong required value or type contributes one FP and one FN.
- Required coverage = non-null required outputs / required expectations. Exact-value accuracy = exact required matches / emitted required outputs.
- Unexpected non-null common fields and expected-null/invalid-field violations count as false positives.
- Optional fields are excluded from required metrics. Optional coverage = present optional outputs / optional expectations; optional exact accuracy = exact optional matches / present optional outputs. Missing optionals are not false negatives.
- Source-specific metrics use the same formulas, but only fields projected into normalized fields count as extracted. Values retained only under `unmapped` are reported as not extracted.
- Declared-null required fields remain false negatives in source precision/recall metrics. A fixture passes that assertion only when the normalized model explicitly projected the null. DNS still cannot semantically validate without a response code; HTTP response bytes may be semantically validated when the common-log `-` marker is explicitly projected as null.
- `unsupported_source_fields` assert that an ambiguous or unsupported source value is not normalized. Such fields do not count as extraction false negatives; expected unmapped assertions independently verify preservation of unsupported source values.
- Each source family has fixed semantic requirements. Validation also requires those source-specific assertions to be declared and exactly extracted, and all parser, generic-field, raw-payload, quality, and preservation checks to pass. Generic fields alone cannot validate a source.
- Parser identification accuracy = correct expected parser / all fixtures. Raw payload preservation is reported independently as exact raw matches / all fixtures. Controls are excluded only from field metrics.
- Results describe these hand-labeled fixtures only; they are not population-wide precision/recall estimates.
