import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arkham import baseline  # noqa: E402


class CompareTests(unittest.TestCase):
    def test_identical_snapshots_have_no_changes(self):
        snap = {"service": {"service:a": {"path": "x"}}}
        self.assertEqual(baseline.compare(snap, snap), [])

    def test_added_removed_and_modified(self):
        old = {"service": {"service:a": {"path": "x"}, "service:b": {}}}
        new = {"service": {"service:a": {"path": "y"}, "service:c": {}}}
        changes = baseline.compare(old, new)
        self.assertEqual(
            [(c.resource_id, c.change) for c in changes],
            [("service:a", "modified"), ("service:b", "removed"),
             ("service:c", "added")])
        self.assertEqual(changes[0].changed_fields, ["path"])

    def test_field_going_from_missing_to_none_is_reported(self):
        change = baseline.compare({"k": {"r": {}}}, {"k": {"r": {"f": None}}})[0]
        self.assertEqual(change.changed_fields, ["f"])

    def test_uncollected_kind_is_not_reported_as_removed(self):
        self.assertEqual(baseline.compare({"task": {"task:a": {}}}, {}), [])

    def test_collected_empty_kind_is_reported_as_removed(self):
        changes = baseline.compare({"task": {"task:a": {}}}, {"task": {}})
        self.assertEqual([c.change for c in changes], ["removed"])

    def test_unlearned_kind_is_not_reported_as_added(self):
        self.assertEqual(baseline.compare({}, {"task": {"task:a": {}}}), [])

    def test_learning_does_not_absorb_changes_to_known_kinds(self):
        old = {"service": {"service:a": {}}}
        new = {"service": {"service:evil": {}}, "task": {"task:a": {}}}
        self.assertEqual(
            baseline.learn_new_kinds(old, new),
            {"service": {"service:a": {}}, "task": {"task:a": {}}})


class StorageTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.path = os.path.join(folder.name, "data", "baseline.json")

    def test_round_trip_leaves_no_temp_files(self):
        snap = {"service": {"service:\u00e9": {"path": "x"}}}
        baseline.save(self.path, snap)
        self.assertEqual(baseline.load(self.path), snap)
        self.assertEqual(os.listdir(os.path.dirname(self.path)),
                         ["baseline.json"])

    def test_missing_file_is_a_first_run(self):
        self.assertIsNone(baseline.load(self.path))

    def test_damaged_files_raise(self):
        path = os.path.join(self.folder, "bad.json")
        for text in ("{", "[]", '{"version": 99, "kinds": {}}',
                     '{"version": 1, "kinds": {"service": []}}'):
            with self.subTest(text=text):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                with self.assertRaises(baseline.BaselineError):
                    baseline.load(path)


if __name__ == "__main__":
    unittest.main()
