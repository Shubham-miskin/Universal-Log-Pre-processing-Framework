import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import ulpf.bronze.writer as bronze_writer
import ulpf.gold.writer as gold_writer
import ulpf.quarantine.writer as quarantine_writer
from ulpf.orchestrator import pipeline
import ulpf.silver.writer as silver_writer


class PipelineIntegrationTests(unittest.TestCase):
    def test_process_line_writes_bronze_silver_and_gold(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bronze_dir = root / "bronze"
            silver_dir = root / "silver"
            gold_dir = root / "gold"
            quarantine_dir = root / "quarantine"
            for path in (bronze_dir, silver_dir, gold_dir, quarantine_dir):
                path.mkdir()

            with patch.object(bronze_writer, "BRONZE_DIR", bronze_dir), patch.object(
                silver_writer, "SILVER_DIR", silver_dir
            ), patch.object(gold_writer, "GOLD_DIR", gold_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
                result = pipeline.process_line(
                    '{"event":"login_failed","user":{"name":"admin"},"ip":"10.0.0.5"}',
                    "integration-auth",
                    forced_format="json",
                    mapping_name="json_app_auth",
                )

            self.assertEqual(result["status"], "normalized")
            self.assertEqual(result["event"].activity, "login_failed")
            self.assertEqual(len(list(bronze_dir.glob("*.jsonl"))), 1)
            self.assertEqual(len(list(silver_dir.glob("*.jsonl"))), 1)
            self.assertEqual(len(list(gold_dir.glob("*.jsonl"))), 1)
            self.assertEqual(list(quarantine_dir.glob("*.jsonl")), [])

    def test_process_line_quarantines_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bronze_dir = root / "bronze"
            quarantine_dir = root / "quarantine"
            bronze_dir.mkdir()
            quarantine_dir.mkdir()

            with patch.object(bronze_writer, "BRONZE_DIR", bronze_dir), patch.object(
                quarantine_writer, "QUARANTINE_DIR", quarantine_dir
            ):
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
