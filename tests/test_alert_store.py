import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arkham.alert_store import StoredAlertEngine


def scan(engine, n, present=True, completed=False, event=False):
    stamp = '2027-01-01T00:%02d:00Z' % n
    scope = dict(deviceId='pc', scanId=str(n))
    row = dict(scope, source='status', sourceEventId=str(n), observedAt=stamp,
               ruleId='fw', resourceId='service:fw', category='protection_health',
               detectionMethod='signature', confidence='high', surface='endpoint', evidence={})
    if event:
        row.update(source='windows-event-log', ruleId='clear', resourceId='log:security',
                   category='behavior', detectionMethod='behavioral')
    summary = dict(scope, status='success', completedAt=stamp,
                   completedRuleIds=[row['ruleId']] if completed else [])
    return engine.process_scan([row] if present else [], summary)


class StoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'private' / 'alerts.json'

    def load(self):
        return StoredAlertEngine(self.path, state_rules=['fw'])

    def test_restart(self):
        engine = self.load()
        aid, = scan(engine, 1)
        engine.acknowledge(aid)
        engine = self.load()
        self.assertEqual(engine.alerts[aid]['status'], 'acknowledged')
        self.assertFalse(scan(engine, 1))
        self.assertFalse(scan(engine, 2))
        self.assertEqual(engine.alerts[aid]['occurrences'], 2)
        engine.resolve(aid)
        engine = self.load()
        self.assertFalse(scan(engine, 2))
        self.assertTrue(scan(engine, 3))

    def test_distinct_windows_event_reopens_after_restart(self):
        engine = self.load()
        aid, = scan(engine, 1, event=True)
        engine.acknowledge(aid)
        engine = self.load()
        self.assertFalse(scan(engine, 1, event=True))
        self.assertEqual(engine.alerts[aid]['status'], 'acknowledged')
        self.assertEqual(scan(engine, 2, event=True), [aid])
        engine = self.load()
        self.assertEqual(engine.alerts[aid]['status'], 'open')
        self.assertEqual(engine.alerts[aid]['occurrences'], 2)
        self.assertFalse(scan(engine, 2, event=True))

    def test_completed_watermark_survives(self):
        engine = self.load()
        scan(engine, 4, present=False, completed=True)
        self.assertFalse(scan(self.load(), 3))

    def test_retention(self):
        with patch('arkham.alert_store.MAX_EVENTS', 2), patch('arkham.alert_store.MAX_SIGNALS', 3):
            engine = self.load()
            aid, = scan(engine, 0)
            for n in range(1, 6):
                scan(engine, n)
            engine = self.load()
            self.assertEqual(len(engine._seen), 2)
            self.assertEqual(len(engine.alerts[aid]['contributingSignals']), 3)
            scan(engine, 3)
            self.assertEqual(engine.alerts[aid]['occurrences'], 6)

    def test_replace_failure_preserves_prior_snapshot(self):
        engine = self.load()
        aid, = scan(engine, 1)
        with patch('arkham.alert_store.os.replace', side_effect=OSError):
            with self.assertRaises(OSError):
                engine.acknowledge(aid)
        self.assertEqual(self.load().alerts[aid]['status'], 'open')
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_corrupt_snapshot_not_reset(self):
        scan(self.load(), 1)
        self.path.write_text('{}', encoding='utf-8')
        with self.assertRaises(ValueError):
            self.load()
        self.assertEqual(self.path.read_text(encoding='utf-8'), '{}')
