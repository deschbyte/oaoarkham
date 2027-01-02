import os
import tempfile
import time
import unittest
from pathlib import Path

from arkham import feeds, runner
from arkham.collectors import indicators
from tests.test_runner import RunnerCase


class ParseTests(unittest.TestCase):
    def test_hosts_and_plain_formats(self):
        found, skipped = feeds.parse([
            "# comment\n", "\n", "127.0.0.1\tlocalhost\n",
            "127.0.0.1\tBad.Example\r\n", "0.0.0.0 a.example b.example # note\n",
            "plain.example\n", "8.8.8.8\n"])
        self.assertEqual(found, {
            "domain:bad.example", "domain:a.example", "domain:b.example",
            "domain:plain.example", "ip:8.8.8.8"})
        self.assertEqual(skipped, 0)

    def test_unusable_entries_are_skipped_and_counted(self):
        found, skipped = feeds.parse([
            "https://shared.example/bad.exe", "192.168.2.1", "two words",
            "single"])
        self.assertEqual(found, set())
        self.assertEqual(skipped, 4)


class ListTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.source = self.folder / "download.txt"

    def add(self, text):
        self.source.write_text(text, encoding="utf-8")
        return feeds.import_list(self.folder, self.source)

    def test_import_replaces_the_last_one_and_keeps_own_list(self):
        own = self.folder / feeds.OWN_LIST
        own.write_text("domain:own.example\n", encoding="utf-8")
        self.add("old.example\n")
        self.assertEqual(self.add("new.example\n"), (1, 0))
        index, warnings = feeds.load_lists(self.folder)
        self.assertEqual(index.values,
                         {"domain:own.example", "domain:new.example"})
        self.assertEqual(warnings, [])
        self.assertEqual(own.read_text(encoding="utf-8"),
                         "domain:own.example\n")

    def test_bad_download_does_not_replace_a_good_list(self):
        self.add("good.example\n")
        for text in ("", "<html>\n<p>try again later</p>\nsite.example\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.add(text)
        index, _ = feeds.load_lists(self.folder)
        self.assertEqual(index.values, {"domain:good.example"})
        self.assertEqual(list(self.folder.glob("*.tmp")), [])

    def test_one_broken_list_does_not_turn_off_the_other(self):
        self.add("good.example\n")
        (self.folder / feeds.OWN_LIST).write_text("nonsense\n", encoding="utf-8")
        index, warnings = feeds.load_lists(self.folder)
        self.assertEqual(index.values, {"domain:good.example"})
        self.assertIn("line 1", warnings[0])

    def test_old_import_is_used_with_a_warning(self):
        self.add("good.example\n")
        old = time.time() - (feeds.STALE_DAYS + 1) * 86400
        os.utime(self.folder / feeds.IMPORTED_LIST, (old, old))
        index, warnings = feeds.load_lists(self.folder)
        self.assertIsNotNone(index)
        self.assertIn("days old", warnings[0])


class CommandTests(RunnerCase):
    def test_import_then_scan_matches(self):
        source = self.folder.parent / "download.txt"
        source.write_text("8.8.8.8\n", encoding="utf-8")
        code, out, _ = self.main("import", str(source))
        self.assertEqual(code, 0)
        self.assertIn("Imported 1", out)

        def run(command):
            rows = self.machine(command)
            if command == indicators.CONNECTION_COMMAND:
                rows[0]["Address"] = "8.8.8.8"
            return rows
        alert, = runner.scan(self.folder, "pc", run=run)["alerts"]
        self.assertEqual(alert["resourceId"], "ip:8.8.8.8")

    def test_missing_file_gives_a_message(self):
        code, _, err = self.main("import", str(self.folder / "none.txt"))
        self.assertEqual(code, 1)
        self.assertIn("Arkham stopped", err)


if __name__ == "__main__":
    unittest.main()
