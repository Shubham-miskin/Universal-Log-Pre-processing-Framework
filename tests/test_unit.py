import os
import unittest

from ulpf.classifier.format_detector import classify
from ulpf.normalize.mapper import normalize
from ulpf.parsers.native.json_parser import parse_json
from ulpf.parsers.native.cef_parser import parse_cef
from ulpf.parsers.native.syslog_parser import parse_syslog
from ulpf.parsers.context import ParseContext
from ulpf.parsers.native.zeek_parser import parse_zeek
from ulpf.parsers.native.key_value_parser import detect_key_value, parse_key_value
from ulpf.parsers.native.delimited_parser import detect_delimited, parse_delimited
from ulpf.events.writer import EventWriter
from ulpf.parsers.unknown_profile import (
    DEFAULT_PROFILE,
    apply_cut,
    collapse_groups,
    learn_cut,
)
from ulpf.ingestion.input import iter_log_lines
from ulpf.ingestion.checkpoint import save_checkpoint, load_checkpoint
from ulpf.ingestion.dedup import DedupIndex
from ulpf.ingestion.manifest import fail_manifest, start_manifest
from ulpf.ingestion.metrics import write_metrics
from ulpf.ingestion.safety import ensure_free_space, remove_expired_files


class ClassifierTests(unittest.TestCase):
    def test_classifies_json_object(self):
        result = classify('{"event": "login_failed"}')

        self.assertEqual(result["format"], "json")
        self.assertGreaterEqual(result["confidence"], 0.9)

    def test_unknown_text_falls_back_to_unknown(self):
        result = classify("plain text without a recognized log format")

        self.assertEqual(result["format"], "unknown")

    def test_classifies_cef_with_syslog_priority_prefix(self):
        result = classify("<134> CEF:0|Vendor|Product|1|100|Denied|5|src=10.0.0.1")

        self.assertEqual(result["format"], "cef")
        self.assertGreaterEqual(result["confidence"], 0.9)

    def test_classifies_rfc3164_without_priority_prefix(self):
        result = classify(
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster "
            "from 173.234.31.186"
        )

        self.assertEqual(result["format"], "syslog")

    def test_parses_cef_with_syslog_priority_prefix(self):
        result = parse_cef(
            "<134> CEF:0|Vendor|Product|1|100|Denied|5|src=10.0.0.1",
            "cef-1",
        )

        self.assertEqual(result["device_vendor"], "Vendor")
        self.assertEqual(result["extensions"]["src"], "10.0.0.1")


class SyslogParserTests(unittest.TestCase):
    def test_preserves_priority_parsing_for_rfc3164(self):
        result = parse_syslog(
            "<34>Oct 11 22:14:15 host sshd[1]: Failed password for root",
            "syslog-pri",
        )

        self.assertEqual(result["facility"], 4)
        self.assertEqual(result["severity"], 2)

    def test_parses_rfc3164_without_priority_and_extracts_auth_failure(self):
        result = parse_syslog(
            "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: "
            "authentication failure; logname= uid=0 euid=0 "
            "tty=NODEVssh ruser= rhost=218.188.2.4",
            "syslog-1",
        )

        self.assertEqual(result["syslog_variant"], "rfc3164")
        self.assertEqual(result["timestamp"], "Jun 14 15:16:01")
        self.assertEqual(result["hostname"], "combo")
        self.assertEqual(result["app_name"], "sshd(pam_unix)[19939]")
        self.assertEqual(result["src_ip"], "218.188.2.4")
        self.assertEqual(result["action"], "denied")
        self.assertNotIn("severity", result)

    def test_extracts_openssh_user_ip_port_and_success_action(self):
        result = parse_syslog(
            "Dec 10 06:55:46 LabSZ sshd[24200]: "
            "Accepted password for alice from 10.0.0.5 port 22 ssh2",
            "syslog-2",
        )

        self.assertEqual(result["user"], "alice")
        self.assertEqual(result["src_ip"], "10.0.0.5")
        self.assertEqual(result["src_port"], 22)
        self.assertEqual(result["action"], "allowed")

    def test_removes_multiple_syslog_delimiter_spaces(self):
        result = parse_syslog(
            "Jul 27 14:41:57 combo kernel:  BIOS-e820: address range",
            "syslog-3",
        )

        self.assertEqual(result["message"], "BIOS-e820: address range")


class JsonParserTests(unittest.TestCase):
    def test_flattens_nested_object(self):
        result = parse_json(
            '{"event":"login_failed","user":{"name":"admin"}}',
            "bronze-1",
        )

        self.assertEqual(result["format"], "json")
        self.assertEqual(result["fields"]["event"], "login_failed")
        self.assertEqual(result["fields"]["user.name"], "admin")

    def test_rejects_non_object_json(self):
        with self.assertRaisesRegex(ValueError, "must be an object"):
            parse_json("[]", "bronze-1")


class KeyValueParserTests(unittest.TestCase):
    def test_detects_and_parses_fortigate_style_line(self):
        line = '<189>date=2025-07-25 time=07:43:43 srcip=10.0.0.1 srcport=5353 action="deny"'

        self.assertGreaterEqual(detect_key_value(line), 0.8)
        result = parse_key_value(line, "id-1")

        self.assertEqual(result["fields"]["srcip"], "10.0.0.1")
        self.assertEqual(result["fields"]["srcport"], 5353)
        self.assertEqual(result["fields"]["action"], "deny")

    def test_does_not_detect_plain_text(self):
        self.assertEqual(detect_key_value("connection failed for user admin"), 0.0)

    def test_does_not_detect_key_values_embedded_in_syslog_message(self):
        line = (
            "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: "
            "authentication failure; logname= uid=0 euid=0 tty=NODEVssh "
            "ruser= rhost=218.188.2.4"
        )
        self.assertEqual(detect_key_value(line), 0.0)

    def test_loghub_linux_and_openssh_messages_are_not_key_value_records(self):
        samples = [
            (
                "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: "
                "authentication failure; logname= uid=0 euid=0 tty=NODEVssh "
                "ruser= rhost=218.188.2.4"
            ),
            (
                "Dec 10 06:55:46 LabSZ sshd[24200]: "
                "pam_unix(sshd:auth): check pass; user unknown"
            ),
        ]
        for line in samples:
            with self.subTest(line=line):
                self.assertEqual(detect_key_value(line), 0.0)


class DelimitedParserTests(unittest.TestCase):
    def test_detects_header_and_maps_following_row(self):
        context = ParseContext(source_name="network")
        self.assertGreater(detect_delimited("src_ip\tdst_ip\tprotocol"), 0.7)
        header = parse_delimited("src_ip\tdst_ip\tprotocol", "id-1", context)
        row = parse_delimited("10.0.0.1\t8.8.8.8\ttcp", "id-2", context)

        self.assertEqual(header["record_type"], "control")
        self.assertEqual(row["fields"]["src_ip"], "10.0.0.1")

    def test_rejects_inconsistent_column_count(self):
        context = ParseContext(source_name="network")
        parse_delimited("src_ip\tdst_ip", "id-1", context)

        with self.assertRaisesRegex(ValueError, "expected 2"):
            parse_delimited("10.0.0.1", "id-2", context)

    def test_does_not_detect_commas_inside_android_message(self):
        line = (
            "03-17 16:13:38.811  1702  2395 D WindowManager: "
            "printFreezingDisplayLogsopening app wtoken = AppWindowToken{token}, "
            "allDrawn= false, startingDisplayed = false"
        )
        self.assertEqual(detect_delimited(line), 0.0)

    def test_does_not_reuse_delimited_context_without_matching_columns(self):
        context = ParseContext(source_name="mixed", format="delimited", delimiter=",", fields=["a", "b", "c"])
        self.assertEqual(detect_delimited("ordinary message, with punctuation", context), 0.0)

    def test_accepts_healthapp_pipe_structure(self):
        line = "20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579"
        self.assertGreater(detect_delimited(line), 0.7)

    def test_loghub_proxifier_message_is_not_delimited(self):
        line = (
            "[10.30 16:49:06] chrome.exe - proxy.cse.cuhk.edu.hk:5070 "
            "close, 0 bytes sent, 0 bytes received, lifetime 00:01"
        )
        self.assertEqual(detect_delimited(line), 0.0)


class EventWriterTests(unittest.TestCase):
    def test_buffers_records_until_context_closes(self):
        import json
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            with EventWriter(Path(directory)) as writer:
                writer.write({"event_id": "one"})
                writer.write({"event_id": "two"})
            files = list(Path(directory).glob("*.jsonl"))
            records = [json.loads(line) for line in files[0].read_text().splitlines()]

        self.assertEqual([record["event_id"] for record in records], ["one", "two"])

    def test_rotates_by_record_count(self):
        import json
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            with EventWriter(Path(directory), max_records=1) as writer:
                writer.write({"event_id": "one"})
                writer.write({"event_id": "two"})
            files = sorted(Path(directory).glob("*.jsonl"))
            self.assertEqual(len(files), 2)
            self.assertEqual(json.loads(files[1].read_text())["event_id"], "two")

    def test_rotation_does_not_reuse_existing_parts(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with EventWriter(output, max_records=1) as writer:
                writer.write({"event_id": "first"})
            with EventWriter(output, max_records=1) as writer:
                writer.write({"event_id": "second"})
            files = sorted(output.glob("*.jsonl"))
            self.assertEqual(len(files), 2)
            self.assertEqual(files[0].read_text().count("first"), 1)
            self.assertEqual(files[1].read_text().count("second"), 1)


class InputTests(unittest.TestCase):
    def test_truncates_and_marks_oversized_line(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.log"
            path.write_text("abcdefghij\n", encoding="utf-8")
            lines = list(iter_log_lines(path, max_line_length=5))

        self.assertEqual(lines[0].payload, "abcde")
        self.assertIn("maximum length", lines[0].error)

    def test_reads_oversized_lines_in_bounded_chunks(self):
        import builtins
        import io
        from pathlib import Path
        from unittest.mock import patch

        class TrackingReader:
            def __init__(self, value):
                self.stream = io.StringIO(value)
                self.read_sizes = []

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                self.stream.close()

            def __iter__(self):
                return iter(self.stream)

            def readline(self, size=-1):
                self.read_sizes.append(size)
                return self.stream.readline(size)

        reader = TrackingReader("x" * 100000 + "\nnext\n" + "y" * 100000)
        with patch.object(builtins, "open", return_value=reader):
            lines = list(iter_log_lines(Path("input.log"), max_line_length=5))

        self.assertEqual(lines[0].payload, "xxxxx")
        self.assertIn("maximum length", lines[0].error)
        self.assertEqual(lines[1].payload, "next")
        self.assertIsNone(lines[1].error)
        self.assertEqual(lines[2].payload, "yyyyy")
        self.assertIn("maximum length", lines[2].error)
        self.assertTrue(reader.read_sizes)
        self.assertLessEqual(max(reader.read_sizes), 7)

    def test_reads_gzip_input(self):
        import gzip
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.log.gz"
            with gzip.open(path, "wt", encoding="utf-8") as handle:
                handle.write("compressed event\n")
            lines = list(iter_log_lines(path))

        self.assertEqual(lines[0].payload, "compressed event")
        self.assertIsNone(lines[0].error)

    def test_checkpoint_round_trip(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "input.log"
            checkpoint = root / "checkpoint.json"
            input_path.write_text("one\n", encoding="utf-8")
            save_checkpoint(checkpoint, input_path, "source", 4)

            self.assertEqual(load_checkpoint(checkpoint, input_path, "source"), 4)

    def test_persistent_deduplication_is_scoped_to_source(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "dedup.sqlite"
            with DedupIndex(index) as dedup:
                self.assertFalse(dedup.seen_or_add("source-a", "same"))
                self.assertTrue(dedup.seen_or_add("source-a", "same"))
                self.assertFalse(dedup.seen_or_add("source-b", "same"))

    def test_failed_manifest_records_checkpoint_context(self):
        import json
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "input.log"
            checkpoint = root / "checkpoint.json"
            input_path.write_text("one\n", encoding="utf-8")
            checkpoint.write_text(json.dumps({"next_line": 7}), encoding="utf-8")
            _, manifest = start_manifest(root / "runs", "source", input_path)

            fail_manifest(manifest, input_path, "source", "failed", "disk full", checkpoint)
            record = json.loads(manifest.read_text(encoding="utf-8"))

        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["last_processed_line"], 7)
        self.assertEqual(record["error"], "disk full")

    def test_retention_removes_only_expired_files(self):
        import tempfile
        import time
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_file = root / "old.jsonl"
            new_file = root / "new.jsonl"
            old_file.write_text("old", encoding="utf-8")
            new_file.write_text("new", encoding="utf-8")
            old_time = time.time() - 3 * 86400
            os.utime(old_file, (old_time, old_time))

            result = remove_expired_files([root], 2)

            self.assertEqual(result, {"files": 1, "bytes": 3})
            self.assertFalse(old_file.exists())
            self.assertTrue(new_file.exists())

    def test_retention_preserves_excluded_checkpoint(self):
        import tempfile
        import time
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkpoint = root / "run.json"
            checkpoint.write_text("checkpoint", encoding="utf-8")
            old_time = time.time() - 3 * 86400
            os.utime(checkpoint, (old_time, old_time))

            result = remove_expired_files([root], 2, exclude=[checkpoint])

            self.assertEqual(result["files"], 0)
            self.assertTrue(checkpoint.exists())

    def test_free_space_check_rejects_unavailable_space(self):
        from pathlib import Path
        from unittest.mock import patch
        import ulpf.ingestion.safety as safety

        usage = type("Usage", (), {"free": 10})()
        with patch.object(safety.shutil, "disk_usage", return_value=usage):
            with self.assertRaisesRegex(OSError, "Insufficient free disk space"):
                ensure_free_space(Path("."), 11)

    def test_metrics_are_atomic_and_machine_readable(self):
        import json
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            path = write_metrics(
                Path(directory),
                {"normalized": 3, "formats": {"json": 3}},
                "run-1",
            )
            record = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(path.name, "run-1.json")
        self.assertEqual(record["metrics_version"], "1.0")
        self.assertEqual(record["normalized"], 3)
        self.assertFalse(path.with_suffix(".tmp").exists())


class ZeekParserTests(unittest.TestCase):
    def test_parses_header_and_connection_row(self):
        context = ParseContext(source_name="zeek-conn")
        parse_zeek("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto", "id-1", context)

        result = parse_zeek(
            "1521911739.436209\tCVazo\t10.47.7.2\t50012\t199.83.129.92\t443\ttcp",
            "id-2",
            context,
        )

        self.assertEqual(result["fields"]["id.orig_h"], "10.47.7.2")
        self.assertEqual(result["fields"]["id.orig_p"], "50012")
        self.assertEqual(result["fields"]["proto"], "tcp")

    def test_applies_zeek_types_and_unset_values(self):
        context = ParseContext(source_name="zeek-conn")
        parse_zeek("#fields\tts\tid.orig_p\tservice", "id-1", context)
        parse_zeek("#types\ttime\tport\tstring", "id-2", context)

        result = parse_zeek("1521911739.4\t443\t-", "id-3", context)

        self.assertEqual(result["fields"]["id.orig_p"], 443)
        self.assertIsNone(result["fields"]["service"])

    def test_marks_control_records(self):
        context = ParseContext(source_name="zeek-conn")

        result = parse_zeek("#close\t2024-04-12-19-34-07", "id-1", context)

        self.assertEqual(result["record_type"], "control")
        self.assertEqual(result["quality_status"], "control")

    def test_rejects_wrong_column_count(self):
        context = ParseContext(source_name="zeek-conn")
        parse_zeek("#fields\tts\tuid", "id-1", context)

        with self.assertRaisesRegex(ValueError, "expected 2"):
            parse_zeek("1.0\tuid\ttoo-many", "id-2", context)


class UnknownProfileTests(unittest.TestCase):
    def test_collapses_bracketed_words(self):
        line = "INFO [worker thread 3] completed"

        self.assertEqual(
            collapse_groups(line),
            "INFO [worker_thread_3] completed",
        )

    def test_applies_learned_word_cut(self):
        header, content = apply_cut(
            "2026-11-03 server ERROR login failed",
            {"cut": "words", "k": 3},
        )

        self.assertEqual(header, "2026-11-03 server ERROR")
        self.assertEqual(content, "login failed")

    def test_learns_common_leading_header_words(self):
        lines = [
            f"2026-11-03 server ERROR message{index}"
            for index in range(100)
        ]

        self.assertEqual(learn_cut(lines), 3)

    def test_default_profile_keeps_full_line(self):
        line = "login failed"

        self.assertEqual(apply_cut(line, DEFAULT_PROFILE), ("", line))

    def test_parse_context_starts_empty_for_each_file(self):
        context = ParseContext(source_name="zeek-conn")

        self.assertEqual(context.fields, [])
        self.assertEqual(context.types, [])
        self.assertIsNone(context.format)


class NormalizationTests(unittest.TestCase):
    def test_maps_json_auth_fields(self):
        parsed = parse_json(
            '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}',
            "bronze-1",
        )

        event = normalize(parsed, "auth-app", "json_app_auth")

        self.assertEqual(event.category, "authentication")
        self.assertEqual(event.activity, "login_failed")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.src_ip, "10.0.0.5")
        self.assertEqual(event.unmapped, {})

    def test_generic_json_aliases_normalize_known_fields_and_preserve_unfamiliar_fields(self):
        parsed = parse_json(
            '{"ts":1710000000,"id.orig_h":"10.0.0.5","id.resp_h":"8.8.8.8",'
            '"proto":"tcp","custom":{"key":"value"}}',
            "bronze-1",
        )

        event = normalize(parsed, "zeek-conn", raw_payload='{"ts":1710000000}')

        self.assertEqual(event.category, "other")
        self.assertEqual(event.parser_evidence, None)
        self.assertEqual(event.unmapped["fields.ts"], 1710000000)
        self.assertEqual(event.src_ip, "10.0.0.5")
        self.assertEqual(event.dst_ip, "8.8.8.8")
        self.assertEqual(event.protocol, "tcp")
        self.assertEqual(event.unmapped["fields.custom.key"], "value")
        self.assertNotIn("fields.id.orig_h", event.unmapped)

    def test_generic_json_recognizes_common_fields_and_safe_port_types(self):
        parsed = parse_json(
            '{"timestamp":"2026-12-02T12:00:00Z","source_ip":"10.0.0.5",'
            '"source_port":"54321","destination_ip":"8.8.8.8",'
            '"destination_port":443,"user":"alice","extra":"keep"}',
            "bronze-1",
        )

        event = normalize(parsed, "generic-json")

        self.assertEqual(event.time, "2026-12-02T12:00:00Z")
        self.assertEqual(event.src_ip, "10.0.0.5")
        self.assertEqual(event.src_port, 54321)
        self.assertEqual(event.dst_ip, "8.8.8.8")
        self.assertEqual(event.dst_port, 443)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.quality_status, "normalized")
        self.assertEqual(event.unmapped, {"fields.extra": "keep"})

    def test_generic_json_with_no_safe_aliases_is_parsed_unmapped(self):
        parsed = parse_json(
            '{"timestamp":1710000000,"source_port":70000,"vendor_code":"A7"}',
            "bronze-1",
        )

        event = normalize(parsed, "generic-json")

        self.assertEqual(event.quality_status, "parsed_unmapped")
        self.assertIsNone(event.time)
        self.assertIsNone(event.src_port)
        self.assertEqual(event.unmapped["fields.timestamp"], 1710000000)
        self.assertEqual(event.unmapped["fields.source_port"], 70000)
        self.assertEqual(event.unmapped["fields.vendor_code"], "A7")

    def test_generic_aliases_normalize_key_value_fields(self):
        parsed = parse_key_value(
            "srcip=10.0.0.1 dstip=8.8.8.8 srcport=1234 dstport=443 proto=tcp action=deny",
            "id-1",
        )

        event = normalize(parsed, "fortigate")

        self.assertEqual(event.src_ip, "10.0.0.1")
        self.assertEqual(event.dst_port, 443)
        self.assertEqual(event.protocol, "tcp")
        self.assertEqual(event.action, "deny")

    def test_unmapped_key_value_keeps_message_and_quality(self):
        event = normalize(
            {
                "bronze_id": "id-1",
                "format": "key_value",
                "parser_name": "key_value",
                "parser_confidence": 0.86,
                "fields": {"vendor_code": "X1", "state_code": "active", "mode_code": "safe"},
            },
            "vendor",
            raw_payload="vendor_code=X1 state_code=active mode_code=safe",
        )

        self.assertEqual(event.quality_status, "parsed_unmapped")
        self.assertEqual(event.message, "vendor_code=X1 state_code=active mode_code=safe")
        self.assertEqual(event.parser_confidence, 0.4)


if __name__ == "__main__":
    unittest.main()
