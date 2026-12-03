import copy
import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.quality_evaluator import (
    _score_fields,
    _score_source_fields,
    _semantic_validation_result,
    evaluate_fixtures,
    load_fixtures,
    render_markdown,
)

FIXTURES = Path("tests/fixtures/quality/golden.jsonl")


class QualityEvaluatorTests(unittest.TestCase):
    def test_golden_fixtures_separate_common_and_source_accuracy(self):
        report = evaluate_fixtures(load_fixtures(FIXTURES))

        self.assertEqual(report["fixture_count"], 36)
        self.assertEqual(report["summary"]["controls_excluded_from_field_metrics"], 4)
        self.assertEqual(report["summary"]["evaluated_records"], 32)
        self.assertEqual(report["generic_common_field_metrics"]["tp"], 151)
        self.assertEqual(report["generic_common_field_metrics"]["fp"], 0)
        self.assertEqual(report["generic_common_field_metrics"]["fn"], 0)
        self.assertEqual(report["generic_common_field_metrics"]["precision"], 1.0)
        self.assertEqual(report["generic_common_field_metrics"]["recall"], 1.0)
        self.assertEqual(report["generic_common_field_metrics"]["field_coverage"], 1.0)
        self.assertEqual(
            report["generic_common_field_metrics"]["exact_field_value_accuracy"], 1.0
        )
        self.assertEqual(report["source_specific_field_metrics"]["tp"], 86)
        self.assertEqual(report["source_specific_field_metrics"]["fp"], 0)
        self.assertEqual(report["source_specific_field_metrics"]["fn"], 2)
        self.assertEqual(report["summary"]["semantically_validated"], 23)
        self.assertEqual(report["summary"]["failed_fixtures"], 0)
        self.assertEqual(report["summary"]["parser_identification_accuracy"], 1.0)
        self.assertEqual(report["summary"]["raw_payloads_preserved"], 36)
        self.assertEqual(report["summary"]["expected_unmapped_preserved"], 14)
        self.assertEqual(report["summary"]["expected_unmapped_fixtures"], 14)
        self.assertEqual(
            report["summary"]["expected_unmapped_preservation_accuracy"], 1.0
        )
        self.assertEqual(report["generic_common_field_metrics"]["optional_fields_total"], 1)
        self.assertEqual(report["generic_common_field_metrics"]["optional_fields_present"], 0)
        self.assertEqual(
            report["per_field"]["generic_common_optional"]["src_port"][
                "optional_field_coverage"
            ],
            0.0,
        )
        self.assertEqual(
            report["per_field"]["generic_common"]["src_ip"]["field_coverage"],
            1.0,
        )
        self.assertEqual(
            report["pipeline_state_counts"],
            {
                "accepted": 0,
                "parsed": 4,
                "mapped": 27,
                "semantically_validated": 0,
                "parsed_unmapped": 5,
            },
        )
        self.assertEqual(
            report["evaluation_state_counts"],
            {
                "accepted": 0,
                "parsed": 4,
                "mapped": 4,
                "semantically_validated": 23,
                "parsed_unmapped": 5,
            },
        )

        dns = next(
            record for record in report["records"]
            if record["fixture_id"] == "zeek-dns-query"
        )
        self.assertTrue(dns["parser_match"])
        self.assertTrue(dns["semantically_validated"])
        self.assertEqual(
            set(dns["source_specific_field_results"].values()),
            {"match"},
        )
        auth = next(
            record for record in report["records"]
            if record["fixture_id"] == "auth-json-login-failed"
        )
        self.assertFalse(auth["semantically_validated"])
        self.assertEqual(auth["semantic_missing_extractions"], ["outcome"])

        drain3 = next(
            record for record in report["records"]
            if record["fixture_id"] == "drain3-template-is-not-mapped"
        )
        self.assertTrue(drain3["passed"])
        self.assertEqual(drain3["actual_quality"], "parsed_unmapped")
        self.assertFalse(drain3["semantically_validated"])

        http_fixtures = [
            record for record in report["records"]
            if record["source_family"] == "http_access"
        ]
        self.assertEqual(len(http_fixtures), 4)
        self.assertTrue(all(record["parser_match"] for record in http_fixtures))
        self.assertEqual(
            sum(record["semantically_validated"] for record in http_fixtures), 4
        )
        missing_bytes = next(
            record for record in http_fixtures
            if record["fixture_id"] == "apache-common-missing-response-size"
        )
        self.assertTrue(missing_bytes["semantically_validated"])
        self.assertEqual(
            missing_bytes["source_specific_field_results"]["response_bytes"],
            "required_expected_null",
        )
        self.assertEqual(
            missing_bytes["source_specific_field_metrics"]["fn"], 1
        )

        incomplete_dns = next(
            record for record in report["records"]
            if record["fixture_id"] == "zeek-dns-incomplete-response"
        )
        self.assertTrue(incomplete_dns["passed"])
        self.assertFalse(incomplete_dns["semantically_validated"])
        self.assertEqual(
            incomplete_dns["source_specific_field_results"]["response_code"],
            "required_expected_null",
        )
        self.assertEqual(
            incomplete_dns["semantic_missing_extractions"],
            ["response_code"],
        )
        self.assertEqual(incomplete_dns["source_specific_field_metrics"]["fn"], 1)

        windows_records = [
            record for record in report["records"]
            if record["source_family"] == "windows_event_xml"
        ]
        self.assertEqual(len(windows_records), 6)
        self.assertTrue(all(record["parser_match"] for record in windows_records))
        self.assertEqual(
            sum(record["semantically_validated"] for record in windows_records), 6
        )
        empty_value = next(
            record for record in windows_records
            if record["fixture_id"] == "windows-event-empty-data-value"
        )
        self.assertEqual(
            empty_value["source_specific_field_results"]["event_data.EmptyValue"],
            "match",
        )
        malformed_xml = next(
            record for record in report["records"]
            if record["fixture_id"] == "malformed-windows-xml-fallback"
        )
        self.assertTrue(malformed_xml["passed"])
        self.assertFalse(malformed_xml["semantically_validated"])

    def test_required_and_optional_metrics_are_independent(self):
        score = _score_fields(
            {
                "expected_fields": {"src_ip": "192.0.2.1"},
                "optional_fields": {"src_port": 443},
            },
            {"src_ip": "192.0.2.1"},
        )

        self.assertEqual((score["tp"], score["fp"], score["fn"]), (1, 0, 0))
        self.assertEqual(score["required_fields_present"], 1)
        self.assertEqual(score["required_fields_total"], 1)
        self.assertEqual(score["optional_tp"], 0)
        self.assertEqual(score["optional_fp"], 0)
        self.assertEqual(score["optional_present"], 0)
        self.assertEqual(score["optional_total"], 1)

        source_score = _score_source_fields(
            {
                "expected_source_fields": {"username": "alice"},
                "optional_source_fields": {
                    "authentication_method": "password",
                },
            },
            "openssh",
            {"user": "alice"},
            {},
        )
        self.assertEqual(source_score["counts"]["tp"], 1)
        self.assertEqual(source_score["counts"]["fn"], 0)
        self.assertEqual(source_score["counts"]["optional_total"], 1)
        self.assertEqual(source_score["counts"]["optional_present"], 0)

    def test_wrong_value_or_type_for_source_field_fails(self):
        fixture = {
            "expected_source_fields": {
                "outcome": "success",
                "username": "alice",
                "source_address": "192.0.2.5",
            },
        }
        source_score = _score_source_fields(
            fixture,
            "openssh",
            {
                "auth_outcome": "failure",
                "user": 17,
                "src_ip": "192.0.2.5",
            },
            {},
        )

        self.assertEqual(source_score["field_results"]["outcome"], "wrong_value_or_type")
        self.assertEqual(source_score["field_results"]["username"], "wrong_value_or_type")
        self.assertEqual(source_score["counts"]["tp"], 1)
        self.assertEqual(source_score["counts"]["fp"], 2)
        self.assertEqual(source_score["counts"]["fn"], 2)
        status = _semantic_validation_result(
            {
                "source_family": "openssh",
                "expected_source_fields": {
                    "outcome": "success",
                    "username": "alice",
                    "source_address": "192.0.2.5",
                },
            },
            passed=False,
            source_field_results={
                "outcome": "wrong_value_or_type",
                "username": "wrong_value_or_type",
                "source_address": "match",
            },
        )
        self.assertFalse(status["validated"])
        self.assertIn("outcome", status["missing_extractions"])

    def test_authentication_outcome_requires_explicit_source_evidence(self):
        report = evaluate_fixtures(load_fixtures(FIXTURES))
        ambiguous = next(
            record for record in report["records"]
            if record["fixture_id"] == "auth-json-login-failed"
        )
        explicit_success = next(
            record for record in report["records"]
            if record["fixture_id"] == "auth-json-success-explicit"
        )
        explicit_failure = next(
            record for record in report["records"]
            if record["fixture_id"] == "auth-json-failure-explicit"
        )
        unsupported = next(
            record for record in report["records"]
            if record["fixture_id"] == "auth-json-unsupported-outcome"
        )

        self.assertFalse(ambiguous["semantically_validated"])
        self.assertEqual(ambiguous["semantic_missing_extractions"], ["outcome"])
        self.assertEqual(
            ambiguous["source_specific_field_results"]["outcome"],
            "intentionally_unsupported",
        )
        self.assertTrue(explicit_success["semantically_validated"])
        self.assertTrue(explicit_failure["semantically_validated"])
        self.assertEqual(
            unsupported["source_specific_field_results"]["outcome"],
            "intentionally_unsupported",
        )
        self.assertFalse(unsupported["semantically_validated"])
        self.assertTrue(unsupported["expected_unmapped_preserved"])
        self.assertEqual(
            unsupported["source_specific_field_metrics"].get("fn", 0),
            0,
        )
        unsupported_fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "auth-json-unsupported-outcome"
        )
        mapped_unsupported = _score_source_fields(
            unsupported_fixture,
            "authentication_json",
            {"auth_outcome": "failure"},
            {"fields.outcome": "pending"},
        )
        self.assertEqual(
            mapped_unsupported["field_results"]["outcome"],
            "unsupported_field_was_mapped",
        )
        self.assertEqual(mapped_unsupported["counts"]["fp"], 1)

        ssh_records = [
            record for record in report["records"]
            if record["source_family"] == "openssh"
        ]
        self.assertEqual(len(ssh_records), 4)
        self.assertTrue(all(record["semantically_validated"] for record in ssh_records))
        invalid_user = next(
            record for record in ssh_records
            if record["fixture_id"] == "openssh-invalid-user"
        )
        self.assertEqual(
            invalid_user["source_specific_field_results"]["authentication_method"],
            "null_or_missing",
        )

    def test_http_wrong_value_or_type_fails_and_missing_required_bytes_is_fn(self):
        wrong_values = {
            "expected_source_fields": {
                "method": "GET",
                "request_uri": "/expected",
                "status_code": 200,
                "response_bytes": 10,
            },
        }
        wrong_score = _score_source_fields(
            wrong_values,
            "http_access",
            {
                "http_method": "GET",
                "http_request_uri": "/actual",
                "http_status_code": "200",
                "http_response_bytes": 10,
            },
            {},
        )
        self.assertEqual(wrong_score["field_results"]["request_uri"], "wrong_value_or_type")
        self.assertEqual(wrong_score["field_results"]["status_code"], "wrong_value_or_type")
        self.assertEqual(
            (wrong_score["counts"]["tp"], wrong_score["counts"]["fp"], wrong_score["counts"]["fn"]),
            (2, 2, 2),
        )

        missing_bytes_fixture = {
            "source_family": "http_access",
            "expected_source_fields": {
                "method": "HEAD",
                "request_uri": "/health",
                "status_code": 204,
            },
            "optional_source_fields": {"protocol_version": "1.0"},
            "expected_null_source_fields": [
                "response_bytes",
                "referrer",
                "user_agent",
            ],
        }
        missing_bytes_score = _score_source_fields(
            missing_bytes_fixture,
            "http_access",
            {
                "http_method": "HEAD",
                "http_request_uri": "/health",
                "http_status_code": 204,
            },
            {},
        )
        self.assertEqual(missing_bytes_score["counts"]["fn"], 1)
        self.assertEqual(missing_bytes_score["counts"]["required_fields_total"], 4)
        self.assertEqual(missing_bytes_score["counts"]["optional_total"], 1)
        self.assertEqual(missing_bytes_score["counts"]["optional_present"], 0)
        status = _semantic_validation_result(
            missing_bytes_fixture,
            passed=False,
            source_field_results=missing_bytes_score["field_results"],
        )
        self.assertFalse(status["validated"])
        self.assertEqual(status["missing_extractions"], ["response_bytes"])

    def test_correct_generic_dns_fields_do_not_validate_unmapped_dns_semantics(self):
        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "zeek-dns-query"
        )
        actual_common = fixture["expected_fields"].copy()
        common_score = _score_fields(fixture, actual_common)
        source_score = _score_source_fields(
            fixture,
            fixture["source_family"],
            actual_common,
            {
                "fields.query": "example.com",
                "fields.qtype_name": "A",
                "fields.rcode_name": "NOERROR",
            },
        )

        self.assertEqual((common_score["fp"], common_score["fn"]), (0, 0))
        self.assertEqual(source_score["counts"]["fn"], 3)
        self.assertEqual(
            set(source_score["field_results"].values()),
            {"retained_unmapped_not_extracted"},
        )
        status = _semantic_validation_result(
            fixture,
            passed=True,
            source_field_results=source_score["field_results"],
        )
        self.assertFalse(status["validated"])
        self.assertEqual(len(status["missing_extractions"]), 3)

    def test_dns_fixture_projects_required_fields_and_preserves_additional_attributes(self):
        report = evaluate_fixtures(load_fixtures(FIXTURES))
        dns = next(
            record for record in report["records"]
            if record["fixture_id"] == "zeek-dns-query"
        )

        self.assertEqual(
            dns["source_specific_field_results"],
            {
                "query_name": "match",
                "query_type": "match",
                "response_code": "match",
            },
        )
        self.assertTrue(dns["semantically_validated"])
        self.assertTrue(dns["raw_payload_preserved"])
        self.assertTrue(dns["expected_unmapped_preserved"])

    def test_missing_dns_source_field_prevents_semantic_validation(self):
        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "zeek-dns-query"
        )
        actual_fields = {
            **fixture["expected_fields"],
            "dns_query_name": "example.com",
            "dns_response_code": "NOERROR",
        }
        source_score = _score_source_fields(
            fixture,
            "dns_zeek",
            actual_fields,
            {},
        )
        status = _semantic_validation_result(
            fixture,
            passed=False,
            source_field_results=source_score["field_results"],
        )

        self.assertEqual(
            source_score["field_results"]["query_type"],
            "missing",
        )
        self.assertFalse(status["validated"])
        self.assertEqual(status["missing_extractions"], ["query_type"])

    def test_incorrect_dns_source_value_fails_semantic_validation(self):
        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "zeek-dns-query"
        )
        actual_fields = {
            **fixture["expected_fields"],
            "dns_query_name": "example.com",
            "dns_query_type": "A",
            "dns_response_code": "SERVFAIL",
        }
        source_score = _score_source_fields(
            fixture,
            "dns_zeek",
            actual_fields,
            {},
        )
        status = _semantic_validation_result(
            fixture,
            passed=False,
            source_field_results=source_score["field_results"],
        )

        self.assertEqual(
            source_score["field_results"]["response_code"],
            "wrong_value_or_type",
        )
        self.assertFalse(status["validated"])
        self.assertEqual(status["missing_extractions"], ["response_code"])

    def test_empty_dns_query_is_extracted_but_does_not_validate_semantics(self):
        report = evaluate_fixtures(load_fixtures(FIXTURES))
        dns = next(
            record for record in report["records"]
            if record["fixture_id"] == "zeek-dns-empty-query"
        )

        self.assertEqual(dns["source_specific_field_results"]["query_name"], "match")
        self.assertFalse(dns["semantically_validated"])
        self.assertEqual(dns["semantic_missing_extractions"], ["query_name"])

    def test_correct_http_timestamp_and_client_ip_do_not_validate_http_semantics(self):
        fixture = {
            "source_family": "http_access",
            "expected_fields": {
                "time": "2026-12-03T08:00:00Z",
                "src_ip": "192.0.2.4",
            },
            "expected_source_fields": {
                "method": "GET",
                "request_uri": "/health",
                "status_code": 200,
                "response_bytes": 17,
            },
        }
        actual_common = fixture["expected_fields"].copy()
        common_score = _score_fields(fixture, actual_common)
        source_score = _score_source_fields(
            fixture,
            "http_access",
            actual_common,
            {},
        )

        self.assertEqual((common_score["fp"], common_score["fn"]), (0, 0))
        status = _semantic_validation_result(
            fixture,
            passed=True,
            source_field_results=source_score["field_results"],
        )
        self.assertFalse(status["validated"])
        self.assertEqual(
            status["missing_extractions"],
            ["method", "request_uri", "response_bytes", "status_code"],
        )

    def test_windows_event_requires_projected_event_data_for_semantic_validation(self):
        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "windows-security-4624"
        )
        source_score = _score_source_fields(
            fixture,
            "windows_event_xml",
            {
                "category": "system",
                "hostname": "WS-01.example.test",
                "time": "2026-12-03T03:45:00.000Z",
            },
            {},
        )
        status = _semantic_validation_result(
            fixture,
            passed=True,
            source_field_results=source_score["field_results"],
        )

        self.assertFalse(status["validated"])
        self.assertEqual(
            status["missing_extractions"],
            [
                "computer",
                "event_data.LogonType",
                "event_data.TargetUserName",
                "event_id",
                "provider",
            ],
        )

    def test_missing_source_assertion_prevents_semantic_validation(self):
        status = _semantic_validation_result(
            {
                "source_family": "openssh",
                "expected_source_fields": {
                    "username": "alice",
                    "source_address": "192.0.2.5",
                },
            },
            passed=True,
            source_field_results={
                "username": "match",
                "source_address": "match",
            },
        )

        self.assertFalse(status["validated"])
        self.assertEqual(status["missing_assertions"], ["outcome"])

        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "openssh-accepted-password"
        )
        fixture = copy.deepcopy(fixture)
        fixture.pop("claim_semantic_validation")
        fixture["expected_source_fields"].pop("outcome")
        report = evaluate_fixtures([fixture])
        self.assertFalse(report["records"][0]["passed"])
        self.assertEqual(
            report["records"][0]["semantic_missing_assertions"],
            ["outcome"],
        )

    def test_raw_payload_preservation_is_independent_of_source_accuracy(self):
        fixture = next(
            fixture for fixture in load_fixtures(FIXTURES)
            if fixture["fixture_id"] == "openssh-accepted-password"
        )
        fixture = copy.deepcopy(fixture)
        fixture["expected_source_fields"]["username"] = "somebody-else"
        report = evaluate_fixtures([fixture])

        self.assertFalse(report["records"][0]["passed"])
        self.assertTrue(report["records"][0]["raw_payload_preserved"])
        self.assertEqual(report["summary"]["raw_payloads_preserved"], 1)
        self.assertEqual(report["summary"]["failed_fixtures"], 1)

    def test_fixture_schema_rejects_duplicate_ids_and_invalid_policy(self):
        valid = {
            "fixture_id": "same",
            "source_family": "drain3_fallback",
            "source_name": "test",
            "raw": "unknown text",
            "expected_parser": "drain3",
            "expected_quality": "parsed_unmapped",
            "expected_fields": {},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixtures.jsonl"
            row = json.dumps(valid)
            path.write_text(f"{row}\n{row}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Duplicate fixture_id"):
                load_fixtures(path)

            invalid_field = dict(valid, fixture_id="invalid", expected_source_fields={"dns_query": "a"})
            path.write_text(json.dumps(invalid_field), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid source-specific fields"):
                load_fixtures(path)

            invalid_type = dict(
                valid,
                fixture_id="invalid-source-type",
                source_family="http_access",
                expected_source_fields={"status_code": "200"},
            )
            path.write_text(json.dumps(invalid_type), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "status_code must have type int"):
                load_fixtures(path)

            overlap = dict(
                valid,
                fixture_id="overlap",
                expected_fields={"src_ip": "192.0.2.1"},
                optional_fields={"src_ip": "192.0.2.1"},
            )
            path.write_text(json.dumps(overlap), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "policies overlap"):
                load_fixtures(path)

            source_overlap = dict(
                valid,
                fixture_id="source-overlap",
                source_family="openssh",
                expected_source_fields={"username": "alice"},
                optional_source_fields={"username": "alice"},
            )
            path.write_text(json.dumps(source_overlap), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "required and optional source-field policies overlap"):
                load_fixtures(path)

            empty_semantic_claim = dict(
                valid,
                fixture_id="empty-claim",
                claim_semantic_validation=True,
            )
            path.write_text(json.dumps(empty_semantic_claim), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "no semantic requirements"):
                load_fixtures(path)

            incomplete_semantic_claim = dict(
                valid,
                fixture_id="incomplete-claim",
                source_family="openssh",
                claim_semantic_validation=True,
                expected_source_fields={"username": "alice"},
            )
            path.write_text(json.dumps(incomplete_semantic_claim), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing required source-specific assertions"):
                load_fixtures(path)

            windows_named_event_data = dict(
                valid,
                fixture_id="windows-named-eventdata",
                source_family="windows_event_xml",
                expected_source_fields={
                    "event_id": 4624,
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "computer": "workstation-01",
                    "event_data.SubjectUserName": "alice",
                },
                claim_semantic_validation=True,
            )
            path.write_text(json.dumps(windows_named_event_data), encoding="utf-8")
            self.assertEqual(len(load_fixtures(path)), 1)

    def test_reports_keep_json_and_markdown_views_distinct(self):
        report = evaluate_fixtures(load_fixtures(FIXTURES))
        human = render_markdown(report)
        machine = json.dumps(report)

        self.assertIn("Generic common-field required accuracy", human)
        self.assertIn("Source-specific required accuracy", human)
        self.assertIn("Optional-field extraction", human)
        self.assertIn("not estimates of accuracy across all real-world logs", human)
        self.assertIn("zeek-dns-incomplete-response", machine)
        self.assertIn("| Failed fixtures | 0 / 36 |", human)
        self.assertIn("windows_event_xml", human)
        self.assertIn('"raw_payload_preserved": true', machine)


if __name__ == "__main__":
    unittest.main()
