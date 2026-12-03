import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import ulpf.events.writer as events_writer
import ulpf.parsers.drain3_parser as drain3_parser
import ulpf.quarantine.writer as quarantine_writer
from ulpf.orchestrator import pipeline
from ulpf.parsers.context import ParseContext


class PipelineIntegrationTests(unittest.TestCase):
    def test_android_text_keeps_drain3_message(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            profile = {"cut": "words", "k": 4, "depth": 3, "sim_th": 0.7}
            with patch.object(drain3_parser, "get_profile", return_value=profile), patch.object(
                drain3_parser, "_miners", {}
            ), patch.object(drain3_parser, "_seen", {}), patch.object(
                events_writer, "EVENTS_DIR", events_dir
            ), patch.object(quarantine_writer, "QUARANTINE_DIR", quarantine_dir):
                result = pipeline.process_line(
                    "03-17 16:13:38.877  2227  2227 D TextView: "
                    "mVisiblity.getValue is false",
                    "android-drain3-test",
                )

            self.assertEqual(result["event"].parser_name, "drain3")
            self.assertEqual(result["event"].message, "D TextView: mVisiblity.getValue is false")
            self.assertEqual(result["event"].quality_status, "parsed_unmapped")

    def test_column_only_delimited_record_is_not_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                result = pipeline.process_line(
                    "value one,value two,value three",
                    "unknown-source",
                    context=ParseContext(source_name="unknown-source"),
                )

            self.assertEqual(result["event"].quality_status, "parsed_unmapped")
            self.assertEqual(result["event"].message, "value one,value two,value three")

    def test_process_line_normalizes_unknown_delimited_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            context = ParseContext(source_name="network")

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                pipeline.process_line("src_ip\tdst_ip\tprotocol", "network", context=context)
                result = pipeline.process_line(
                    "10.0.0.1\t8.8.8.8\ttcp", "network", context=context
                )

            self.assertEqual(result["event"].source_format, "delimited")
            self.assertEqual(result["event"].src_ip, "10.0.0.1")
            self.assertEqual(result["event"].dst_ip, "8.8.8.8")
            self.assertEqual(result["event"].protocol, "tcp")
            self.assertEqual(result["event"].parser_evidence, "detected by delimited detector")

    def test_http_access_auto_detection_normalizes_and_preserves_raw_payload(self):
        raw = (
            '2001:db8::8 - - [03/Dec/2026:09:12:00 +0000] '
            '"GET /health HTTP/1.1" 200 12 "-" "Example Agent"'
        )
        malformed = (
            '192.0.2.50 - - [03/Dec/2026:09:17:00 +0000] '
            '"GET /broken HTTP/1.1 200 5'
        )

        valid_result = pipeline.process_record(
            "http-valid",
            raw,
            "nginx-access",
            event_writer=lambda _record: None,
        )
        malformed_result = pipeline.process_record(
            "http-malformed",
            malformed,
            "malformed-http-access",
            event_writer=lambda _record: None,
        )

        self.assertEqual(valid_result["status"], "normalized")
        self.assertEqual(valid_result["format"], "http_access")
        self.assertEqual(valid_result["event"].parser_name, "http_access_native")
        self.assertEqual(valid_result["event"].http_method, "GET")
        self.assertEqual(valid_result["event"].http_request_uri, "/health")
        self.assertEqual(valid_result["event"].http_status_code, 200)
        self.assertEqual(valid_result["event"].http_response_bytes, 12)
        self.assertEqual(valid_result["event"].src_ip, "2001:db8::8")
        self.assertEqual(valid_result["event"].raw_payload, raw)
        self.assertEqual(valid_result["event"].unmapped["fields.ident"], "-")

        self.assertEqual(malformed_result["status"], "normalized")
        self.assertEqual(malformed_result["format"], "unknown")
        self.assertEqual(malformed_result["event"].parser_name, "drain3")
        self.assertEqual(malformed_result["event"].raw_payload, malformed)

    def test_windows_event_xml_normalizes_named_data_and_preserves_extensions(self):
        raw = (
            '<w:Event xmlns:w="http://schemas.microsoft.com/win/2004/08/events/event" '
            'xmlns:x="urn:vendor" x:source="test"><w:System>'
            '<w:Provider Name="Microsoft-Windows-Security-Auditing" Guid="provider-guid"/>'
            '<w:EventID Qualifiers="0">4624</w:EventID><w:Level>2</w:Level>'
            '<w:TimeCreated SystemTime="2026-12-03T03:45:00.000Z"/>'
            '<w:Channel>Security</w:Channel><w:Computer>WS-01</w:Computer>'
            '<w:Execution ProcessID="4" ThreadID="12"/></w:System>'
            '<w:EventData><w:Data Name="TargetUserName">alice</w:Data>'
            '<w:Data Name="LogonType">3</w:Data></w:EventData>'
            '<x:Extension x:flag="true"><x:Value>retained</x:Value></x:Extension>'
            '</w:Event>'
        )
        written = []
        result = pipeline.process_record(
            "windows-event-1",
            raw,
            "windows-integration",
            event_writer=written.append,
        )

        self.assertEqual(result["status"], "normalized")
        self.assertEqual(result["format"], "xml")
        self.assertEqual(result["event"].source_format, "windows_event_xml")
        self.assertEqual(result["event"].parser_name, "windows_event_xml_native")
        self.assertEqual(result["event"].time, "2026-12-03T03:45:00.000Z")
        self.assertEqual(result["event"].hostname, "WS-01")
        self.assertEqual(result["event"].severity_id, 4)
        self.assertEqual(result["event"].windows_event["event_id"], 4624)
        self.assertEqual(
            result["event"].windows_event["event_data"]["TargetUserName"],
            "alice",
        )
        self.assertEqual(
            result["event"].windows_event["event_data"]["LogonType"],
            "3",
        )
        self.assertTrue(
            result["event"].windows_event["additional_root_elements"]
        )
        self.assertEqual(result["event"].raw_payload, raw)
        self.assertEqual(written[0]["raw_payload"], raw)
        self.assertEqual(written[0]["windows_event"]["event_id"], 4624)

    def test_malformed_windows_xml_is_quarantined_with_original_payload(self):
        raw = "<Event><System>"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                result = pipeline.process_line(
                    raw,
                    "windows-malformed",
                    forced_format="xml",
                )

            self.assertEqual(result["status"], "quarantined")
            self.assertEqual(result["stage"], "parser")
            quarantine_records = [
                json.loads(line)
                for path in quarantine_dir.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(quarantine_records), 1)
            self.assertEqual(quarantine_records[0]["raw_payload"], raw)

    def test_prefers_cef_over_key_value_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                result = pipeline.process_line(
                    "<134> CEF:0|Vendor|Product|1|100|Denied|5|src=10.0.0.1",
                    "cef-source",
                )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].source_format, "cef")
            self.assertEqual(result["event"].parser_name, "cef_native")

    def test_process_line_normalizes_key_value_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                result = pipeline.process_line(
                    '<189>date=2025-07-25 time=07:43:43 srcip=10.0.0.1 srcport=5353 '
                    'dstip=8.8.8.8 dstport=53 proto=17 action="deny"',
                    "fortigate",
                )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].source_format, "key_value")
            self.assertEqual(result["event"].src_ip, "10.0.0.1")
            self.assertEqual(result["event"].dst_ip, "8.8.8.8")
            self.assertEqual(result["event"].src_port, 5353)
            self.assertEqual(result["event"].action, "deny")
            self.assertEqual(result["event"].parser_name, "key_value")
            self.assertEqual(result["event"].parser_evidence, "detected by key_value detector")

    def test_process_line_normalizes_linux_and_openssh_syslog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                linux = pipeline.process_line(
                    "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: "
                    "authentication failure; logname= uid=0 euid=0 "
                    "tty=NODEVssh ruser= rhost=218.188.2.4",
                    "Linux_2k",
                )
                openssh = pipeline.process_line(
                    "Dec 10 06:55:46 LabSZ sshd[24200]: "
                    "Accepted password for alice from 10.0.0.5 port 22 ssh2",
                    "OpenSSH_2k",
                )

            self.assertEqual(linux["event"].source_format, "syslog")
            self.assertEqual(linux["event"].quality_status, "mapped")
            self.assertEqual(linux["event"].processing_state, "mapped")
            self.assertEqual(linux["event"].src_ip, "218.188.2.4")
            self.assertEqual(linux["event"].action, "denied")
            self.assertEqual(linux["event"].hostname, "combo")
            self.assertEqual(linux["event"].auth_outcome, "failure")
            self.assertEqual(linux["event"].auth_service, "sshd")
            self.assertEqual(openssh["event"].source_format, "syslog")
            self.assertEqual(openssh["event"].user, "alice")
            self.assertEqual(openssh["event"].src_ip, "10.0.0.5")
            self.assertEqual(openssh["event"].src_port, 22)
            self.assertEqual(openssh["event"].action, "allowed")
            self.assertEqual(openssh["event"].auth_outcome, "success")
            self.assertEqual(openssh["event"].auth_method, "password")
            self.assertEqual(openssh["event"].auth_service, "sshd")
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_process_line_uses_auth_json_and_csv_firewall_mappings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                auth = pipeline.process_line(
                    '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}',
                    "auth-app",
                )
                firewall = pipeline.process_line(
                    "2026-12-02T12:00:00Z,edge-fw,blocked,192.0.2.10",
                    "csv-source",
                )

            self.assertEqual(auth["event"].category, "authentication")
            self.assertEqual(auth["event"].activity, "login_failed")
            self.assertEqual(auth["event"].user, "admin")
            self.assertEqual(auth["event"].src_ip, "10.0.0.5")
            self.assertIsNone(auth["event"].auth_outcome)
            self.assertEqual(firewall["event"].category, "network_activity")
            self.assertEqual(firewall["event"].time, "2026-12-02T12:00:00Z")
            self.assertEqual(firewall["event"].hostname, "edge-fw")
            self.assertEqual(firewall["event"].activity, "blocked")
            self.assertEqual(firewall["event"].src_ip, "192.0.2.10")
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_authentication_outcomes_and_malformed_json_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            malformed_path = (
                Path("tests/fixtures/authentication/malformed-auth-json.log")
            )
            malformed_raw = malformed_path.read_text(
                encoding="utf-8"
            ).rstrip("\r\n")

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                failed_ssh = pipeline.process_line(
                    "Dec 10 06:55:46 LabSZ sshd[24200]: "
                    "Failed password for invalid user guest from 2001:db8::8 "
                    "port 2222 ssh2",
                    "OpenSSH_2k",
                )
                invalid_address = pipeline.process_line(
                    "Dec 10 06:55:47 LabSZ sshd[24200]: "
                    "Accepted password for alice from not-an-ip port 22 ssh2",
                    "OpenSSH_2k",
                )
                explicit_json = pipeline.process_line(
                    '{"event":"login","outcome":"failed","method":"password",'
                    '"service":"web-auth","user":{"name":"alice"},'
                    '"ip":"203.0.113.8","tenant":"keep"}',
                    "auth-app",
                )
                unsupported_json = pipeline.process_line(
                    '{"event":"login_failed","outcome":"pending",'
                    '"user":{"name":"bob"},"ip":"192.0.2.9"}',
                    "auth-app",
                )
                malformed = pipeline.process_line(malformed_raw, "auth-app")

            self.assertEqual(failed_ssh["event"].auth_outcome, "failure")
            self.assertEqual(failed_ssh["event"].auth_method, "password")
            self.assertEqual(failed_ssh["event"].auth_service, "sshd")
            self.assertEqual(failed_ssh["event"].user, "guest")
            self.assertEqual(failed_ssh["event"].src_ip, "2001:db8::8")

            self.assertIsNone(invalid_address["event"].src_ip)
            self.assertEqual(
                invalid_address["event"].unmapped["auth_source_address_raw"],
                "not-an-ip",
            )

            event = explicit_json["event"]
            self.assertEqual(event.auth_outcome, "failure")
            self.assertEqual(event.auth_method, "password")
            self.assertEqual(event.auth_service, "web-auth")
            self.assertEqual(event.unmapped, {"fields.tenant": "keep"})

            self.assertIsNone(unsupported_json["event"].auth_outcome)
            self.assertEqual(
                unsupported_json["event"].unmapped["fields.outcome"],
                "pending",
            )
            self.assertEqual(malformed["status"], "quarantined")
            quarantine_record = json.loads(
                next(quarantine_dir.glob("*.jsonl")).read_text(encoding="utf-8")
            )
            self.assertEqual(quarantine_record["raw_payload"], malformed_raw)
            self.assertIn("Invalid JSON", quarantine_record["reason"])

    def test_process_line_accepts_compatible_event_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            with patch.object(quarantine_writer, "QUARANTINE_DIR", quarantine_dir):
                with events_writer.EventWriter(events_dir) as writer:
                    result = pipeline.process_line(
                        '{"event":"login_failed"}',
                        "integration-auth",
                        forced_format="json",
                        event_writer=writer.write,
                    )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(len(list(events_dir.glob("*.jsonl"))), 1)

    def test_file_ingestion_uses_configured_events_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample")

            self.assertEqual(summary["normalized"], 1)
            self.assertEqual(len(list(events_dir.glob("*.jsonl"))), 1)

    def test_failed_ingestion_finalizes_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ), patch("ulpf.ingestion.file_ingest.process_line", side_effect=OSError("disk full")):
                from ulpf.ingestion.file_ingest import ingest_file

                with self.assertRaisesRegex(OSError, "disk full"):
                    ingest_file(input_path, "sample", manifest_dir=root / "runs")

            manifests = list((root / "runs").glob("*.json"))
            self.assertEqual(len(manifests), 1)
            record = json.loads(manifests[0].read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["error"], "disk full")

    def test_successful_ingestion_writes_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            metrics_dir = root / "metrics"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", metrics_dir=metrics_dir)

            metrics = list(metrics_dir.glob("*.json"))
            self.assertEqual(len(metrics), 1)
            record = json.loads(metrics[0].read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "completed")
            self.assertEqual(record["normalized"], summary["normalized"])
            self.assertEqual(record["formats"], {"json": 1})

    def test_partitioned_output_uses_source_and_date_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "auth", partition_output=True)

            partition = events_dir / "source=auth" / f"date={time.strftime('%Y-%m-%d', time.gmtime())}"
            output_files = list(partition.glob("*.jsonl"))
            self.assertEqual(len(output_files), 1)
            self.assertEqual(summary["output_files"], [str(output_files[0])])

    def test_flat_output_remains_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                ingest_file(input_path, "auth")

            self.assertEqual(len(list(events_dir.glob("*.jsonl"))), 1)
            self.assertFalse(list(events_dir.glob("source=*")))

    def test_partition_source_name_is_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                ingest_file(input_path, "../auth/service", partition_output=True)

            self.assertEqual(len(list(events_dir.glob("source=auth_service/date=*/*.jsonl"))), 1)

    def test_folder_ingestion_writes_one_metrics_file_per_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_dir = root / "inputs"
            input_dir.mkdir()
            (input_dir / "one.log").write_text('{"event":"one"}\n', encoding="utf-8")
            (input_dir / "two.log").write_text('{"event":"two"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_path

                summaries = ingest_path(input_dir, metrics_dir=root / "metrics")

            self.assertEqual(len(summaries), 2)
            self.assertEqual(len(list((root / "metrics").glob("*.json"))), 2)

    def test_failed_ingestion_writes_failure_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            metrics_dir = root / "metrics"

            with patch("ulpf.ingestion.file_ingest.process_line", side_effect=OSError("disk full")):
                from ulpf.ingestion.file_ingest import ingest_file

                with self.assertRaisesRegex(OSError, "disk full"):
                    ingest_file(input_path, "sample", metrics_dir=metrics_dir)

            record = json.loads(next(metrics_dir.glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["error"], "disk full")

    def test_retention_and_disk_guard_are_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ), patch("ulpf.ingestion.file_ingest.ensure_free_space") as free_space:
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", min_free_bytes=1)

            free_space.assert_called_once()
            self.assertEqual(summary["retention_deleted"], {"files": 0, "bytes": 0})

    def test_insufficient_space_fails_manifest_before_processing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")

            with patch(
                "ulpf.ingestion.file_ingest.ensure_free_space",
                side_effect=OSError("Insufficient free disk space"),
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                with self.assertRaisesRegex(OSError, "Insufficient free disk space"):
                    ingest_file(input_path, "sample", manifest_dir=root / "runs", min_free_bytes=100)

            record = json.loads(next((root / "runs").glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "failed")

    def test_interrupted_ingestion_finalizes_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"login_failed"}\n', encoding="utf-8")

            with patch("ulpf.ingestion.file_ingest.process_line", side_effect=KeyboardInterrupt):
                from ulpf.ingestion.file_ingest import ingest_file

                with self.assertRaises(KeyboardInterrupt):
                    ingest_file(input_path, "sample", manifest_dir=root / "runs")

            record = json.loads(next((root / "runs").glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "interrupted")

    def test_interruption_preserves_checkpoint_and_resume_completes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text(
                '{"event":"one"}\n{"event":"two"}\n{"event":"three"}\n',
                encoding="utf-8",
            )
            checkpoint = root / "checkpoint.json"
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.file_ingest import ingest_file
            original_process_line = __import__(
                "ulpf.ingestion.file_ingest", fromlist=["process_line"]
            ).process_line
            calls = 0

            def interrupt_after_first(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise KeyboardInterrupt
                return original_process_line(*args, **kwargs)

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ), patch("ulpf.ingestion.file_ingest.process_line", side_effect=interrupt_after_first):
                with self.assertRaises(KeyboardInterrupt):
                    ingest_file(
                        input_path,
                        "sample",
                        checkpoint_path=checkpoint,
                        manifest_dir=root / "runs",
                    )

            checkpoint_record = json.loads(checkpoint.read_text(encoding="utf-8"))
            self.assertEqual(checkpoint_record["next_line"], 1)

            summary = ingest_file(
                input_path,
                "sample",
                checkpoint_path=checkpoint,
                manifest_dir=root / "runs",
            )
            self.assertEqual(summary["normalized"], 2)
            self.assertFalse(checkpoint.exists())

    def test_corrupt_gzip_fails_with_manifest_and_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "broken.log.gz"
            input_path.write_bytes(b"not a gzip stream")

            from ulpf.ingestion.file_ingest import ingest_file

            with self.assertRaises((OSError, EOFError)):
                ingest_file(
                    input_path,
                    "broken",
                    manifest_dir=root / "runs",
                    metrics_dir=root / "metrics",
                )

            manifest = json.loads(next((root / "runs").glob("*.json")).read_text(encoding="utf-8"))
            metric = json.loads(next((root / "metrics").glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual(metric["status"], "failed")

    def test_output_write_error_is_reported_and_manifest_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"write-failure"}\n', encoding="utf-8")
            events_dir = root / "events"
            events_dir.mkdir()

            from ulpf.ingestion.file_ingest import ingest_file

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                events_writer.EventWriter, "write", side_effect=OSError("output disk full")
            ):
                with self.assertRaisesRegex(OSError, "output disk full"):
                    ingest_file(input_path, "sample", manifest_dir=root / "runs")

            record = json.loads(next((root / "runs").glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["error"], "output disk full")

    def test_manifest_finalize_failure_is_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"manifest-failure"}\n', encoding="utf-8")

            from ulpf.ingestion.file_ingest import ingest_file

            with patch("ulpf.ingestion.file_ingest.finish_manifest", side_effect=OSError("manifest unavailable")):
                with self.assertRaisesRegex(OSError, "manifest unavailable"):
                    ingest_file(input_path, "sample", manifest_dir=root / "runs")

    def test_metrics_capture_all_record_categories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text(
                '{"event":"one"}\n{"event":"one"}\n\nnot valid json\n',
                encoding="utf-8",
            )
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.file_ingest import ingest_file

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                summary = ingest_file(
                    input_path,
                    "sample",
                    deduplicate=True,
                    metrics_dir=root / "metrics",
                )

            metric = json.loads(next((root / "metrics").glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(metric["input_lines"], 4)
            self.assertEqual(metric["blank"], 1)
            self.assertEqual(metric["duplicates"], 1)
            self.assertEqual(metric["normalized"], summary["normalized"])
            self.assertEqual(metric["quarantined"], summary["quarantined"])

    def test_summary_separates_accepted_from_semantically_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unmapped_input = root / "unknown.jsonl"
            unmapped_input.write_text('{"vendor_event_code":"A7"}\n', encoding="utf-8")
            mapped_input = root / "auth.jsonl"
            mapped_input.write_text(
                '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}\n',
                encoding="utf-8",
            )
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            metrics_dir = root / "metrics"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                unmapped = ingest_file(
                    unmapped_input,
                    "unknown-json",
                    metrics_dir=metrics_dir,
                )
                mapped = ingest_file(mapped_input, "auth-app")

            self.assertEqual(unmapped["normalized"], 1)
            self.assertEqual(unmapped["accepted"], 1)
            self.assertEqual(unmapped["semantically_normalized"], 0)
            self.assertEqual(unmapped["mapped"], 0)
            self.assertEqual(unmapped["parsed"], 1)
            self.assertEqual(unmapped["processing_stage_counts"], {
                "accepted": 1,
                "parsed": 1,
                "mapped": 0,
                "semantically_validated": 0,
                "parsed_unmapped": 1,
            })
            self.assertEqual(unmapped["quality_statuses"], {"parsed_unmapped": 1})
            self.assertEqual(mapped["accepted"], 1)
            self.assertEqual(mapped["mapped"], 1)
            self.assertEqual(mapped["semantically_validated"], 0)
            self.assertEqual(mapped["semantically_normalized"], 0)
            metric = json.loads(next(metrics_dir.glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(metric["semantically_normalized"], 0)

    def test_processing_stages_distinguish_mapped_unmapped_and_quarantined(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "auth.jsonl"
            mapped_raw = '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}'
            unmapped_raw = '{"vendor_event_code":"A7"}'
            invalid_raw = "{not valid json}"
            input_path.write_text(
                "\n".join((mapped_raw, unmapped_raw, invalid_raw)) + "\n",
                encoding="utf-8",
            )
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "auth-app")

            self.assertEqual(summary["normalized"], 2)
            self.assertEqual(summary["accepted"], 2)
            self.assertEqual(summary["quarantined"], 1)
            self.assertEqual(summary["processing_stage_counts"], {
                "accepted": 3,
                "parsed": 2,
                "mapped": 1,
                "semantically_validated": 0,
                "parsed_unmapped": 1,
            })
            self.assertEqual(summary["processing_state_counts"], {
                "accepted": 1,
                "parsed": 0,
                "mapped": 1,
                "semantically_validated": 0,
                "parsed_unmapped": 1,
            })
            self.assertEqual(summary["quality_statuses"], {
                "mapped": 1,
                "parsed_unmapped": 1,
                "quarantined": 1,
            })

            output_records = [
                json.loads(line)
                for path in events_dir.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                {record["raw_payload"] for record in output_records},
                {mapped_raw, unmapped_raw},
            )
            unmapped_event = next(
                record for record in output_records
                if record["raw_payload"] == unmapped_raw
            )
            self.assertEqual(unmapped_event["processing_state"], "parsed_unmapped")
            self.assertEqual(
                unmapped_event["unmapped"],
                {"fields.vendor_event_code": "A7"},
            )
            quarantined = [
                json.loads(line)
                for path in quarantine_dir.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(quarantined[0]["raw_payload"], invalid_raw)
            self.assertEqual(quarantined[0]["processing_state"], "accepted")

    def test_large_file_processes_without_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "large.log"
            input_path.write_text(
                "".join('{"event":"heartbeat","sequence":%d}\n' % index for index in range(2500)),
                encoding="utf-8",
            )
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.file_ingest import ingest_file

            started = time.perf_counter()
            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                summary = ingest_file(input_path, "large")
            elapsed = time.perf_counter() - started

            self.assertEqual(summary["normalized"], 2500)
            self.assertEqual(summary["quarantined"], 0)
            self.assertGreater(summary["lines_per_second"], 0)
            self.assertLess(elapsed, 30)

    def test_oversized_input_is_quarantined(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text("abcdefghij\n", encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", max_line_length=5)

            self.assertEqual(summary["quarantined"], 1)
            self.assertEqual(summary["normalized"], 0)

    def test_deduplicate_is_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"same"}\n{"event":"same"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", deduplicate=True)

            self.assertEqual(summary["normalized"], 1)
            self.assertEqual(summary["duplicates"], 1)

    def test_dedup_index_does_not_enable_deduplication_by_itself(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"same"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            dedup_index = root / "dedup.sqlite"

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                ingest_file(input_path, "sample", dedup_index_path=dedup_index)
                summary = ingest_file(
                    input_path,
                    "sample",
                    deduplicate=True,
                    dedup_index_path=dedup_index,
                )

            self.assertEqual(summary["normalized"], 1)
            self.assertEqual(summary["duplicates"], 0)

    def test_persistent_deduplication_survives_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"same"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            dedup_index = root / "dedup.sqlite"

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                first = ingest_file(input_path, "sample", deduplicate=True, dedup_index_path=dedup_index)
                second = ingest_file(input_path, "sample", deduplicate=True, dedup_index_path=dedup_index)

            self.assertEqual(first["normalized"], 1)
            self.assertEqual(second["normalized"], 0)
            self.assertEqual(second["duplicates"], 1)

    def test_persistent_dedup_does_not_skip_interrupted_line_on_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"retry-me"}\n', encoding="utf-8")
            checkpoint = root / "checkpoint.json"
            dedup_index = root / "dedup.sqlite"
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.file_ingest import ingest_file

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                with patch(
                    "ulpf.ingestion.file_ingest.process_line",
                    side_effect=KeyboardInterrupt,
                ):
                    with self.assertRaises(KeyboardInterrupt):
                        ingest_file(
                            input_path,
                            "sample",
                            deduplicate=True,
                            checkpoint_path=checkpoint,
                            dedup_index_path=dedup_index,
                        )

                summary = ingest_file(
                    input_path,
                    "sample",
                    deduplicate=True,
                    checkpoint_path=checkpoint,
                    dedup_index_path=dedup_index,
                )

            self.assertEqual(summary["normalized"], 1)
            self.assertEqual(summary["duplicates"], 0)
            output_lines = [
                line
                for path in events_dir.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(output_lines), 1)

    def test_checkpoint_skips_completed_lines_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text('{"event":"one"}\n{"event":"two"}\n', encoding="utf-8")
            checkpoint = root / "checkpoint.json"
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.checkpoint import save_checkpoint
            save_checkpoint(checkpoint, input_path, "sample", 1)
            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", checkpoint_path=checkpoint)

            self.assertEqual(summary["normalized"], 1)
            self.assertFalse(checkpoint.exists())

    def test_checkpoint_restores_delimited_parser_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "sample.log"
            input_path.write_text("src_ip\tdst_ip\n10.0.0.1\t8.8.8.8\n", encoding="utf-8")
            checkpoint = root / "checkpoint.json"
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            from ulpf.ingestion.checkpoint import save_checkpoint
            save_checkpoint(checkpoint, input_path, "sample", 1)
            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_file

                summary = ingest_file(input_path, "sample", checkpoint_path=checkpoint)

            self.assertEqual(summary["normalized"], 1)
            records = [
                json.loads(line)
                for output in events_dir.glob("*.jsonl")
                for line in output.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(records[0]["src_ip"], "10.0.0.1")

    def test_folder_checkpoint_paths_are_isolated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_dir = root / "inputs"
            input_dir.mkdir()
            (input_dir / "one.log").write_text('{"event":"one"}\n', encoding="utf-8")
            (input_dir / "two.log").write_text('{"event":"two"}\n', encoding="utf-8")
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            checkpoint_dir = root / "checkpoints"

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                from ulpf.ingestion.file_ingest import ingest_path

                summaries = ingest_path(
                    input_dir, checkpoint_path=checkpoint_dir, manifest_dir=root / "runs"
                )

            self.assertEqual([summary["normalized"] for summary in summaries], [1, 1])
            self.assertEqual(len(list((root / "runs").glob("*.json"))), 2)

    def test_reprocess_enforces_retry_limit(self):
        from unittest.mock import patch
        import ulpf.orchestrator.reprocess as reprocess_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine_dir = root / "quarantine"
            quarantine_dir.mkdir()
            quarantine_file = quarantine_dir / "2025-01-01.jsonl"
            record = {
                "quarantine_id": "q1",
                "bronze_id": "b1",
                "raw_payload": "bad",
                "source_name": "sample",
                "retry_count": 0,
            }
            quarantine_file.write_text(json.dumps(record) + "\n", encoding="utf-8")
            resolved_file = quarantine_dir / "resolved.jsonl"

            with patch.object(reprocess_module, "QUARANTINE_DIR", quarantine_dir), patch.object(
                reprocess_module, "RESOLVED_FILE", resolved_file
            ), patch.object(
                reprocess_module,
                "process_record",
                return_value={"status": "quarantined", "stage": "parse", "reason": "bad"},
            ):
                first = reprocess_module.reprocess(max_retries=1)
                second = reprocess_module.reprocess(max_retries=1)

            self.assertEqual(first["still_failing"], 1)
            self.assertEqual(second["retry_limit"], 1)
    def test_process_line_normalizes_zeek_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            context = ParseContext(source_name="zeek-conn")

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                pipeline.process_line(
                    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
                    "zeek-conn",
                    context=context,
                )
                result = pipeline.process_line(
                    "1521911739.436209\tCVazo\t10.47.7.2\t50012\t199.83.129.92\t443\ttcp",
                    "zeek-conn",
                    context=context,
                )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].source_format, "zeek")
            self.assertEqual(result["event"].category, "network_activity")
            self.assertEqual(result["event"].src_ip, "10.47.7.2")
            self.assertEqual(result["event"].src_port, 50012)
            self.assertEqual(result["event"].dst_ip, "199.83.129.92")
            self.assertEqual(result["event"].dst_port, 443)
            self.assertEqual(result["event"].protocol, "tcp")
            self.assertEqual(result["event"].parser_name, "zeek_conn")
            self.assertEqual(result["event"].quality_status, "mapped")
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_process_line_normalizes_dns_and_preserves_additional_zeek_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            context = ParseContext(source_name="zeek-dns")
            fields = (
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
                "\tproto\tquery\tqtype\tqtype_name\trcode\trcode_name\tAA"
                "\tanswers\tTTLs\textra"
            )
            types = (
                "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring"
                "\tcount\tenum\tcount\tenum\tbool\tvector[string]"
                "\tvector[interval]\tstring"
            )
            raw = (
                "1735689600.123\tC2\t2001:db8::8\t53000\t2001:db8::1\t53"
                "\tudp\texample.com\t1\tA\t0\tNOERROR\tT\t192.0.2.1,192.0.2.2"
                "\t60,120\tretained"
            )

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                for line in (fields, types):
                    pipeline.process_line(line, "zeek-dns", context=context)
                result = pipeline.process_line(raw, "zeek-dns", context=context)

            event = result["event"]
            self.assertEqual(result["status"], "normalized")
            self.assertEqual(event.dns_query_name, "example.com")
            self.assertEqual(event.dns_query_type, "A")
            self.assertEqual(event.dns_response_code, "NOERROR")
            self.assertEqual(event.src_ip, "2001:db8::8")
            self.assertIs(event.unmapped["fields.AA"], True)
            self.assertEqual(
                event.unmapped["fields.answers"],
                ["192.0.2.1", "192.0.2.2"],
            )
            self.assertEqual(event.unmapped["fields.TTLs"], [60.0, 120.0])
            self.assertEqual(event.unmapped["fields.extra"], "retained")
            self.assertEqual(event.raw_payload, raw)
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_malformed_zeek_dns_row_is_quarantined_with_raw_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()
            context = ParseContext(source_name="zeek-dns")
            fields = "#fields\tts\tuid\tquery"
            malformed = "1735689600.123\tC2"

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                pipeline.process_line(fields, "zeek-dns", context=context)
                result = pipeline.process_line(
                    malformed,
                    "zeek-dns",
                    context=context,
                )

            self.assertEqual(result["status"], "quarantined")
            quarantine_record = json.loads(
                next(quarantine_dir.glob("*.jsonl")).read_text(encoding="utf-8")
            )
            self.assertEqual(quarantine_record["raw_payload"], malformed)
            self.assertIn("expected 3", quarantine_record["reason"])

    def test_process_line_writes_one_lossless_event(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            for path in (events_dir, quarantine_dir):
                path.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                raw_payload = '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}'
                result = pipeline.process_line(
                    raw_payload,
                    "integration-auth",
                    forced_format="json",
                    mapping_name="json_app_auth",
                )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].activity, "login_failed")
            self.assertEqual(result["event"].parser_name, "json_native")
            self.assertEqual(result["event"].quality_status, "mapped")
            self.assertEqual(result["event"].processing_state, "mapped")
            event_files = list(events_dir.glob("*.jsonl"))
            self.assertEqual(len(event_files), 1)
            record = json.loads(event_files[0].read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(record["raw_payload"], raw_payload)
            self.assertIn("enrichment", record)
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_generic_json_without_common_fields_is_not_marked_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_dir = root / "events"
            quarantine_dir = root / "quarantine"
            events_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(events_writer, "EVENTS_DIR", events_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                raw_payload = '{"vendor_event_code":"A7"}'
                result = pipeline.process_line(raw_payload, "generic-json")

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].quality_status, "parsed_unmapped")
            self.assertEqual(result["event"].unmapped, {"fields.vendor_event_code": "A7"})
            event_file = next(events_dir.glob("*.jsonl"))
            record = json.loads(event_file.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(record["quality_status"], "parsed_unmapped")
            self.assertEqual(record["raw_payload"], raw_payload)

    def test_process_line_quarantines_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine_dir = root / "quarantine"
            quarantine_dir.mkdir()

            with patch.object(quarantine_writer, "QUARANTINE_DIR", quarantine_dir):
                result = pipeline.process_line(
                    "{not valid json}",
                    "integration-auth",
                    forced_format="json",
                    mapping_name="json_app_auth",
                )

            self.assertEqual(result["status"], "quarantined")
            self.assertEqual(result["stage"], "parser")
            records = [
                json.loads(line)
                for path in quarantine_dir.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["raw_payload"], "{not valid json}")
if __name__ == "__main__":
    unittest.main()
