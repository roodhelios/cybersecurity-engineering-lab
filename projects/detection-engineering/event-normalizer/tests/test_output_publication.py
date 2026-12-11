"""A failed file normalization must preserve the prior complete review."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1]/"src"
sys.path.insert(0, str(SRC))
from event_normalizer import cli

EVENT = '{"timestamp":"2026-12-11T12:00:00Z","event_type":"flow"}'


class OutputPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root/"source.jsonl"
        self.output = self.root/"normalized.jsonl"
        self.source.write_text(EVENT+"\n")
        self.output.write_bytes(b"prior complete review\n")

    def invoke(self, source=None):
        with patch("sys.stderr", new_callable=io.StringIO) as errors:
            result = cli.main([str(source or self.source), "--output", str(self.output)])
        return result, errors.getvalue()

    def assert_preserved(self):
        self.assertEqual(self.output.read_bytes(), b"prior complete review\n")
        self.assertEqual(list(self.root.glob(".normalize-*")), [])

    def test_malformed_tail_preserves_prior_complete_output(self):
        self.source.write_text(EVENT+"\n{bad\n")
        status, diagnostic = self.invoke()
        self.assertEqual(status, 2)
        self.assertIn(":2: invalid JSON", diagnostic)
        self.assert_preserved()

    def test_bad_new_output_is_not_published(self):
        self.output.unlink()
        self.source.write_text(EVENT+"\n[]\n")
        self.assertEqual(self.invoke()[0], 2)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".normalize-*")), [])

    def test_complete_success_replaces_output_privately(self):
        self.assertEqual(self.invoke()[0], 0)
        records = self.output.read_text().splitlines()
        self.assertEqual(len(records), 1)
        self.assertEqual(json.loads(records[0])["event_type"], "flow")
        if os.name == "posix":
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob(".normalize-*")), [])

    def test_empty_valid_input_publishes_empty_complete_output(self):
        self.source.write_text("\n \n")
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(self.output.read_bytes(), b"")

    def test_unicode_decode_failure_preserves_prior_output(self):
        self.source.write_bytes(EVENT.encode()+b"\n\xff\n")
        self.assertEqual(self.invoke()[0], 2)
        self.assert_preserved()

    def test_overlong_tail_preserves_prior_output(self):
        self.source.write_text(EVENT+"\n"+" "*(cli.MAX_LINE_CHARS+1))
        status, diagnostic = self.invoke()
        self.assertEqual(status, 2)
        self.assertIn(":2: line exceeds", diagnostic)
        self.assert_preserved()

    def test_nonfinite_raw_fields_reject_instead_of_emitting_invalid_json(self):
        self.source.write_text(EVENT[:-1]+',"unselected":NaN}\n')
        status, diagnostic = self.invoke()
        self.assertEqual(status, 2)
        self.assertIn("not finite JSON", diagnostic)
        self.assert_preserved()

    def test_infinite_port_rejects_without_traceback(self):
        self.source.write_text(EVENT[:-1]+',"src_port":1e999}\n')
        self.assertEqual(self.invoke()[0], 2)
        self.assert_preserved()

    def test_excessive_json_nesting_rejects_without_traceback(self):
        self.source.write_text("["*2000+"0"+"]"*2000+"\n")
        self.assertEqual(self.invoke()[0], 2)
        self.assert_preserved()

    def test_output_symlink_is_not_followed_or_replaced(self):
        self.output.unlink()
        target = self.root/"other.jsonl"
        target.write_bytes(b"keep target")
        self.output.symlink_to(target)
        self.assertEqual(self.invoke()[0], 2)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_bytes(), b"keep target")

    def test_hardlinked_input_alias_rejects(self):
        self.output.unlink()
        os.link(self.source, self.output)
        self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(self.source.read_text(), EVENT+"\n")

    def test_success_replaces_only_destination_not_its_other_hardlink(self):
        other = self.root/"retained-old.jsonl"
        os.link(self.output, other)
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(other.read_bytes(), b"prior complete review\n")
        self.assertFalse(other.samefile(self.output))

    def test_output_symlink_loop_returns_failure_without_traceback(self):
        self.output.unlink()
        self.output.symlink_to(self.output.name)
        self.assertEqual(self.invoke()[0], 2)
        self.assertTrue(self.output.is_symlink())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX named pipe required")
    def test_special_output_rejects_without_opening_pipe(self):
        self.output.unlink()
        os.mkfifo(self.output)
        self.assertEqual(self.invoke()[0], 2)

    def test_directory_destination_rejects(self):
        self.output.unlink()
        self.output.mkdir()
        self.assertEqual(self.invoke()[0], 2)
        self.assertTrue(self.output.is_dir())

    def test_rename_failure_cleans_temporary_file(self):
        with patch.object(cli.os, "replace", side_effect=OSError("synthetic rename failure")):
            self.assertEqual(self.invoke()[0], 2)
        self.assert_preserved()

    def test_flush_failure_cleans_temporary_file(self):
        with patch.object(cli.os, "fsync", side_effect=OSError("synthetic flush failure")):
            self.assertEqual(self.invoke()[0], 2)
        self.assert_preserved()

    def test_interruption_cleans_only_attempt_output(self):
        with patch.object(cli, "normalize_jsonl", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.invoke()
        self.assert_preserved()

    def test_stdin_can_publish_a_file_without_closing_stdin(self):
        source = io.StringIO(EVENT+"\n")
        with patch("sys.stdin", source):
            self.assertEqual(self.invoke("-")[0], 0)
        self.assertFalse(source.closed)

    def test_streaming_stdout_still_exposes_prefix_on_late_error(self):
        self.source.write_text(EVENT+"\n{bad\n")
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            with patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(cli.main([str(self.source)]), 2)
            self.assertEqual(len(output.getvalue().splitlines()), 1)

    def test_real_module_preserves_output_after_late_error(self):
        self.source.write_text(EVENT+"\n{bad\n")
        result = subprocess.run([sys.executable, "-m", "event_normalizer", str(self.source),
            "--output", str(self.output)], env=os.environ | {"PYTHONPATH":str(SRC)},
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assert_preserved()


class LineBoundTests(unittest.TestCase):
    def test_line_boundary_includes_newline(self):
        line = EVENT+" "*(cli.MAX_LINE_CHARS-len(EVENT)-1)+"\n"
        output = io.StringIO()
        self.assertEqual(cli.normalize_jsonl(io.StringIO(line), output), 1)
        with self.assertRaisesRegex(cli.JsonlInputError, "line exceeds"):
            cli.normalize_jsonl(io.StringIO(line[:-1]+" \n"), io.StringIO())

    def test_long_blank_line_is_bounded_too(self):
        with self.assertRaisesRegex(cli.JsonlInputError, ":1: line exceeds"):
            cli.normalize_jsonl(io.StringIO(" "*(cli.MAX_LINE_CHARS+1)), io.StringIO())

    def test_reader_never_requests_unbounded_input(self):
        class Bounded(io.StringIO):
            def readline(self, size=-1):
                if size != cli.MAX_LINE_CHARS+1:
                    raise AssertionError("unbounded read")
                return super().readline(size)
        self.assertEqual(cli.normalize_jsonl(Bounded(EVENT+"\n"), io.StringIO()), 1)


if __name__ == "__main__":
    unittest.main()
