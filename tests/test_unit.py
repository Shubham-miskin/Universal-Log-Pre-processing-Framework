import unittest

from ulpf.classifier.format_detector import classify
from ulpf.normalize.mapper import normalize
from ulpf.parsers.native.json_parser import parse_json
from ulpf.parsers.unknown_profile import (
    DEFAULT_PROFILE,
    apply_cut,
    collapse_groups,
    learn_cut,
)


class ClassifierTests(unittest.TestCase):
    def test_classifies_json_object(self):
        result = classify('{"event": "login_failed"}')

        self.assertEqual(result["format"], "json")
        self.assertGreaterEqual(result["confidence"], 0.9)

    def test_unknown_text_falls_back_to_unknown(self):
        result = classify("plain text without a recognized log format")

        self.assertEqual(result["format"], "unknown")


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


if __name__ == "__main__":
    unittest.main()
