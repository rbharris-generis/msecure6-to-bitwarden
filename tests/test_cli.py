"""End-to-end tests for msecure6_to_bitwarden.cli. Synthetic data only."""

import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from msecure6_to_bitwarden.cli import EXIT_FAILURE, EXIT_OK, EXIT_WARNINGS, default_output_path, run

FIXTURE = Path(__file__).parent / "data" / "synthetic_export.csv"

# Every secret-looking value in the fixture. None may ever appear in output.
FIXTURE_SECRETS = [
    "alice@example.com", "Fake#Pw}*1", "AB1|6|cd2", "4111", "123", "Test Holder", "mailpw",
    "JBSWY3DPEHPK3PXP", "000111222", "pw1", "pw2", "10-20-30", "sometime soon", "Example Shop",
    "Use for refills", "www.example.com", "1000000001",
]

CLEAN_FILE = "mSecure6 CSV export file,,,\r\nClean|1,Login,,,Username|7|zz-user-zz,Password|8|zz-pass-zz"


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def write_input(self, text: str, name: str = "export.csv") -> Path:
        path = self.dir / name
        # write_bytes, not write_text(newline=""), which needs Python 3.10+.
        path.write_bytes(text.encode("utf-8"))
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = run([str(a) for a in argv], out=out, err=err)
        return code, out.getvalue(), err.getvalue()


class ConversionRunTests(CliTestCase):
    def test_fixture_converts_with_expected_warnings(self):
        src = self.dir / "export.csv"
        shutil.copy(FIXTURE, src)
        code, out, err = self.run_cli(src)
        self.assertEqual(code, EXIT_WARNINGS)  # unknown type 99 + bad expiry
        self.assertEqual(err, "")
        doc = json.loads(default_output_path(src).read_text(encoding="utf-8"))
        self.assertEqual(len(doc["items"]), 16)
        self.assertIn("records parsed: 16", out)
        self.assertIn("securely delete", out)

    def test_no_secret_values_printed(self):
        src = self.dir / "export.csv"
        shutil.copy(FIXTURE, src)
        for extra in ([], ["--dry-run"], ["--folder-by-type", "-o", self.dir / "x.json"]):
            code, out, err = self.run_cli(src, *extra)
            for secret in FIXTURE_SECRETS:
                self.assertNotIn(secret, out + err, secret)

    def test_non_builtin_template_names_not_printed(self):
        # Hand-built file without IDs, so the second line cannot be joined
        # and its field entry lands in the template column.
        src = self.write_input(
            "A,Login,,,Username|7|u\r\n"
            'tail,"URL|2|https://zz.example/?t=zz-token-zz",,\r\n'
            "B,zz-custom-template-zz,,,Combo|6|1"
        )
        code, out, err = self.run_cli(src, "--dry-run")
        self.assertEqual(code, EXIT_WARNINGS)
        for secret in ("zz-token-zz", "zz.example", "zz-custom-template-zz"):
            self.assertNotIn(secret, out + err)
        self.assertIn("other template #", out)
        self.assertIn("Login: 1", out)

    def test_clean_file_exit_zero_and_note_newlines(self):
        src = self.write_input(CLEAN_FILE + "\r\nN|2,Secure Note,,a\\nb,")
        code, _, _ = self.run_cli(src)
        self.assertEqual(code, EXIT_OK)
        doc = json.loads(default_output_path(src).read_text(encoding="utf-8"))
        self.assertEqual(doc["items"][1]["notes"], "a\nb")

    def test_folder_ids_resolve(self):
        src = self.dir / "export.csv"
        shutil.copy(FIXTURE, src)
        out_path = self.dir / "out.json"
        self.run_cli(src, "--folder-by-type", "-o", out_path)
        doc = json.loads(out_path.read_text(encoding="utf-8"))
        ids = {f["id"] for f in doc["folders"]}
        self.assertEqual(len(ids), 7)
        self.assertTrue(all(i["folderId"] in ids for i in doc["items"]))

    def test_dry_run_writes_nothing(self):
        src = self.write_input(CLEAN_FILE)
        code, out, _ = self.run_cli(src, "--dry-run")
        self.assertEqual(code, EXIT_OK)
        self.assertFalse(default_output_path(src).exists())
        self.assertIn("Dry run", out)

    def test_malformed_record_warns_without_values(self):
        src = self.write_input(CLEAN_FILE + '\r\nBad|9,Login,,"zz-broken-zz,Password|8|zz-secret-zz')
        code, out, err = self.run_cli(src)
        self.assertEqual(code, EXIT_WARNINGS)
        for secret in ("zz-broken-zz", "zz-secret-zz", "zz-user-zz", "zz-pass-zz", "Bad"):
            self.assertNotIn(secret, out + err)
        self.assertIn("record 2", out)


class FileSafetyTests(CliTestCase):
    def test_output_mode_is_0600(self):
        src = self.write_input(CLEAN_FILE)
        self.run_cli(src)
        mode = stat.S_IMODE(os.stat(default_output_path(src)).st_mode)
        self.assertEqual(mode, 0o600)

    def test_force_replacement_is_0600(self):
        src = self.write_input(CLEAN_FILE)
        target = default_output_path(src)
        target.write_text("old")
        os.chmod(target, 0o644)
        code, _, _ = self.run_cli(src, "--force")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        self.assertNotEqual(target.read_text(), "old")
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.endswith(".tmp")], [])

    def test_refuses_to_overwrite_without_force(self):
        src = self.write_input(CLEAN_FILE)
        target = default_output_path(src)
        target.write_text("keep me")
        code, _, err = self.run_cli(src)
        self.assertEqual(code, EXIT_FAILURE)
        self.assertIn("--force", err)
        self.assertEqual(target.read_text(), "keep me")

    def test_refuses_input_equals_output(self):
        src = self.write_input(CLEAN_FILE)
        before = src.read_bytes()
        for force in ([], ["--force"]):
            code, _, err = self.run_cli(src, "-o", src, *force)
            self.assertEqual(code, EXIT_FAILURE)
            self.assertIn("same file", err)
        self.assertEqual(src.read_bytes(), before)

    def test_refuses_input_equals_output_via_symlink(self):
        src = self.write_input(CLEAN_FILE)
        link = self.dir / "link.json"
        link.symlink_to(src)
        code, _, err = self.run_cli(src, "-o", link, "--force")
        self.assertEqual(code, EXIT_FAILURE)
        self.assertIn("same file", err)

    def test_missing_input(self):
        code, _, err = self.run_cli(self.dir / "nope.csv")
        self.assertEqual(code, EXIT_FAILURE)
        self.assertIn("does not exist", err)

    def test_invalid_utf8(self):
        src = self.dir / "bad.csv"
        src.write_bytes(b"mSecure6 CSV export file\r\nX|1,Login,,,Password|8|\xff\xfe")
        code, _, err = self.run_cli(src)
        self.assertEqual(code, EXIT_FAILURE)
        self.assertFalse(default_output_path(src).exists())

    def test_input_file_unchanged(self):
        src = self.write_input(CLEAN_FILE)
        before = (src.read_bytes(), os.stat(src).st_mtime_ns)
        self.run_cli(src)
        self.assertEqual((src.read_bytes(), os.stat(src).st_mtime_ns), before)

    def test_bad_arguments_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run(["--no-such-flag"], out=io.StringIO(), err=io.StringIO())
        self.assertEqual(ctx.exception.code, 2)


class SanitizedSampleTests(unittest.TestCase):
    """Optional check against your own sanitized sample export.

    Drop a small export with fake or dead-account data at
    tests/data/sample.csv to check that it parses with no warnings. It is
    git-ignored, so it is never committed. Asserts COUNTS only, so a
    failure message can never show a value. Skipped when absent.
    """

    SAMPLE = Path(__file__).parent / "data" / "sample.csv"

    @unittest.skipUnless(SAMPLE.exists(), "sanitized sample not present")
    def test_sample_parses_cleanly(self):
        from msecure6_to_bitwarden.cli import read_input
        from msecure6_to_bitwarden.convert import convert_records

        parsed = read_input(self.SAMPLE)
        converted = convert_records(parsed.records)
        self.assertGreater(len(parsed.records), 0)
        self.assertEqual(len(parsed.warnings) + len(converted.warnings), 0)
        self.assertEqual(converted.stats.items_with_fallback, 0)


if __name__ == "__main__":
    unittest.main()
