import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from mizan.analyzer import analyze_repository


class AnalyzerTests(unittest.TestCase):

    def test_detects_eval(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                "result = eval(user_input)\n",
                encoding="utf-8",
            )

            result = analyze_repository(str(root))

            self.assertEqual(result["files_scanned"], 1)
            self.assertTrue(
                any(
                    item["rule"] == "dynamic-execution"
                    for item in result["findings"]
                )
            )

    def test_ignores_non_source_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "notes.txt").write_text(
                "eval(x)", encoding="utf-8"
            )

            result = analyze_repository(str(root))
            self.assertEqual(result["files_scanned"], 0)

    def test_ignores_git_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            git_dir = root / ".git"
            git_dir.mkdir()

            (git_dir / "hidden.py").write_text(
                "eval(x)", encoding="utf-8"
            )

            result = analyze_repository(str(root))
            self.assertEqual(result["files_scanned"], 0)

    def test_detects_real_todo_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "sample.py").write_text(
                "# TODO: implement validation\n",
                encoding="utf-8",
            )

            result = analyze_repository(str(root))

            self.assertTrue(
                any(
                    item["rule"] == "todo"
                    for item in result["findings"]
                )
            )

    def test_ignores_todo_pattern_definition(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "analyzer.py").write_text(
                'TODO_PATTERN = re.compile(r"\\b(TODO|FIXME|XXX)\\b")\n',
                encoding="utf-8",
            )

            result = analyze_repository(str(root))

            self.assertFalse(
                any(
                    item["rule"] == "todo"
                    for item in result["findings"]
                )
            )


    def test_source_inventory_counts_supported_languages(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "main.py").write_text("value = 1\\n", encoding="utf-8")
            (root / "app.ts").write_text("const value = 1;\\n", encoding="utf-8")
            (root / "view.jsx").write_text("const view = 1;\\n", encoding="utf-8")
            result = analyze_repository(str(root))

        inventory = result["source_inventory"]
        self.assertEqual(inventory["eligible_files"], 3)
        self.assertEqual(inventory["analyzed_files"], 3)
        self.assertEqual(inventory["languages"]["python"]["eligible_files"], 1)
        self.assertEqual(inventory["languages"]["typescript"]["analyzed_files"], 1)
        self.assertEqual(inventory["languages"]["javascript"]["analyzed_files"], 1)

    def test_source_inventory_excludes_unreadable_files_from_analyzed_count(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("value = 1\\n", encoding="utf-8")
            (root / "b.js").write_text("const value = 1;\\n", encoding="utf-8")

            def analyze(path, root, custom_rules=()):
                if path.name == "b.js":
                    return [{"rule": "file-read-error", "file": "b.js"}]
                return []

            with patch("mizan.analyzer.analyze_file", side_effect=analyze):
                result = analyze_repository(str(root))

        inventory = result["source_inventory"]
        self.assertEqual(inventory["eligible_files"], 2)
        self.assertEqual(inventory["analyzed_files"], 1)
        self.assertEqual(inventory["languages"]["javascript"]["analyzed_files"], 0)
        self.assertEqual(inventory["languages"]["python"]["analyzed_files"], 1)


class W1PrecisionClosureTests(unittest.TestCase):
    """W-1 measured precision classes (2026-12-01, MEASUREMENT.md §17):
    every documented rule-intent exclusion is name-tested in BOTH
    directions — the measured FP shape is suppressed AND a value-shaped
    real finding on the same rule keeps firing. Shapes are lifted from
    the frozen P1-gate sample (scripts/measure_p1_gate.py,
    ENGINE_CLOSED_W1)."""

    REAL_ENTROPY_KEY = "gsk_7fK2mN9pQ4rT6vW8xY0zA1"

    def _rules(self, root):
        result = analyze_repository(str(root))
        return result, [item["rule"] for item in result["findings"]]

    # -- surface: vendor bundle ------------------------------------

    def test_static_assets_bundle_not_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / "app" / "static" / "assets"
            nested.mkdir(parents=True)
            (nested / "index-B1JzV4Vu.js").write_text(
                "eval(payload)\n", encoding="utf-8"
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 0)
            self.assertNotIn("dynamic-execution", rules)

    def test_static_non_bundle_js_still_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "static").mkdir()
            (root / "static" / "app.js").write_text(
                "eval(payload)\n", encoding="utf-8"
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 1)
            self.assertIn("dynamic-execution", rules)

    # -- surface: type declarations --------------------------------

    def test_dts_declaration_file_not_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "types").mkdir()
            (root / "types" / "api.d.ts").write_text(
                f'const token = "{self.REAL_ENTROPY_KEY}";\n',
                encoding="utf-8",
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 0)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    def test_ts_source_sibling_still_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "types").mkdir()
            (root / "types" / "api.ts").write_text(
                f'const token = "{self.REAL_ENTROPY_KEY}";\n',
                encoding="utf-8",
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 1)
            self.assertIn("hardcoded-secret-candidate", rules)

    # -- surface: test fixtures (e2e tree, conftest.py) -------------

    def test_e2e_tree_not_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "e2e").mkdir()
            (root / "e2e" / "login.spec.js").write_text(
                "eval(payload)\n", encoding="utf-8"
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 0)
            self.assertNotIn("dynamic-execution", rules)

    def test_conftest_fixture_not_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pkg").mkdir()
            (root / "pkg" / "conftest.py").write_text(
                f'api_key = "{self.REAL_ENTROPY_KEY}"\n',
                encoding="utf-8",
            )
            result, rules = self._rules(root)
            self.assertEqual(result["files_scanned"], 0)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    # -- secrets: value-level W-1 classes ---------------------------

    def test_secret_angle_token_value_suppressed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'API_KEY = "<|image_pad|>"\n', encoding="utf-8"
            )
            _, rules = self._rules(root)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    def test_secret_prose_value_suppressed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'api_key = "your-supabase-key"\n', encoding="utf-8"
            )
            _, rules = self._rules(root)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    def test_secret_identifier_value_suppressed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'api_key = "FCC_DSH_DESKTOP_API_KEY"\n', encoding="utf-8"
            )
            _, rules = self._rules(root)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    def test_secret_comment_prose_line_suppressed(self):
        # measured codex.py:374 shape: clean-looking value, the LINE
        # declares a placeholder — the frozen adjudication basis is the
        # whole verbatim code line.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'api_key = "strix-codex-oauth",  # placeholder; the hook '
                "overwrites Authorization\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    def test_secret_real_entropy_on_clean_line_still_fires(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                f'api_key = "{self.REAL_ENTROPY_KEY}"  # rotate quarterly\n',
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertIn("hardcoded-secret-candidate", rules)

    def test_secret_key_carried_marker_still_fires(self):
        # FP10 documented contract
        # (tests/rules/test_documented_fp_status.py): a marker word
        # inside the KEY keeps firing — the W-1 comment-prose class is
        # comment-scoped by design, never key- or value-scoped.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                "FAKE_SAMPLE = \"api_key = 'sk-abc123deadbeef'\"  "
                "# detector test input\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertIn("hardcoded-secret-candidate", rules)

    # -- secrets: template-token family -----------------------------

    def test_secret_tokenizer_special_token_suppressed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'API_KEY = "<image_soft_token>"\n', encoding="utf-8"
            )
            _, rules = self._rules(root)
            self.assertNotIn("hardcoded-secret-candidate", rules)

    # -- sql-injection: constant/identifier binding ------------------

    def test_sql_concat_identifier_binding_suppressed(self):
        # measured v0001_code_schema.py:91 shape
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                'PROMPT_COLUMNS = " (id TEXT)"\n'
                'conn.execute("CREATE TABLE code_prompts_new"'
                " + PROMPT_COLUMNS)\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertNotIn("sql-injection", rules)

    def test_sql_join_placeholder_generator_suppressed(self):
        # measured code_sessions_sqlite.py join-of-bind-slots shape
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                'conn.execute(",".join(f"{key} = ?" for key in cols))\n',
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertNotIn("sql-injection", rules)

    def test_sql_pragma_fstring_suppressed(self):
        # measured sqlite_database.py:184 shape (PRAGMA takes no binds)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                "conn.execute(f\"PRAGMA user_version={next_version}\")\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertNotIn("sql-injection", rules)

    def test_sql_value_position_concat_still_fires(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                "conn.execute(\"SELECT * FROM users WHERE name = '\""
                " + user_input + \"'\")\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertIn("sql-injection", rules)

    def test_sql_fstring_value_still_fires(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                'conn.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertIn("sql-injection", rules)

    def test_sql_percent_format_still_fires(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "db.py").write_text(
                'conn.execute("SELECT * FROM t WHERE id = %s" % uid)\n',
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertIn("sql-injection", rules)

    # -- bidi-override-chars: detection-constant class ---------------

    def test_bidi_regex_char_class_suppressed(self):
        # measured helpers.ts:276 shape: a sanitizer regex DEFINING the
        # control range (real invisible chars inside the class)
        regex_line = (
            "  const INVISIBLE_RE = /[\\u0000-\\u0008\\u000B"
            "\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "helpers.ts").write_text(regex_line, encoding="utf-8")
            _, rules = self._rules(root)
            self.assertNotIn("bidi-override-chars", rules)

    def test_bidi_named_detection_constant_suppressed(self):
        # measured posting_guard.py:73/:74 shape: constants whose NAMES
        # declare the detection intent
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "posting_guard.py").write_text(
                'BIDI = "\u200e\u200f\u202a\u202b\u202c\u202d\u202e'
                '\u2066\u2067\u2068\u2069"\n'
                'BIDI_TAMPER = "\u202d\u202e\u2066\u2067\u2068\u2069"'
                "  # overrides and isolates\n",
                encoding="utf-8",
            )
            _, rules = self._rules(root)
            self.assertNotIn("bidi-override-chars", rules)

    def test_bidi_attack_shape_still_fires(self):
        # attack shape: bidi hidden in an ordinary string, no detection
        # class, no intent-declaring name — keeps firing
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.py").write_text(
                'username = "user\u202everified"\n', encoding="utf-8"
            )
            _, rules = self._rules(root)
            self.assertIn("bidi-override-chars", rules)


if __name__ == "__main__":
    unittest.main()
