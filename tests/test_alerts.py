import unittest

from arkham.alerts import AlertEngine


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = AlertEngine(state_rules=['fw', 'av', 'mal'])

    def scan(self, minute, rules=(), completed=(), status='success', errors=None, device='d', **extra):
        time = '2027-01-01T%02d:%02d:00Z' % divmod(minute, 60)
        common = dict(scanId=str(minute), deviceId=device)
        summary = dict(common, completedAt=time, status=status, errors=errors or {},
                       completedRuleIds=list(completed))
        rows = []
        for rule in rules:
            row = dict(common, source='status', sourceEventId=str(minute), observedAt=time,
                       surface='endpoint', detectionMethod='behavioral', ruleId=rule,
                       resourceId='service:' + rule, category='protection_health',
                       confidence='medium', evidence={})
            row.update(extra)
            rows.append(row)
        return self.engine.process_scan(rows, summary)

    def test_distinct_log_event_reopens_once(self):
        fields = dict(source='windows-event-log', category='behavior')
        aid, = self.scan(0, ['clear'], **fields)
        self.engine.acknowledge(aid)
        self.assertFalse(self.scan(1, ['clear'], sourceEventId='0', **fields))
        self.assertEqual(self.engine.alerts[aid]['status'], 'acknowledged')
        self.assertEqual(self.scan(2, ['clear'], **fields), [aid])
        self.assertEqual(self.engine.alerts[aid]['status'], 'open')
        self.assertEqual(self.engine.alerts[aid]['occurrences'], 2)
        self.assertFalse(self.scan(3, ['clear'], **fields))

    def test_other_repeats_stay_acknowledged(self):
        for source, category in [('persistence', 'behavior'), ('windows-event-log', 'configuration')]:
            fields = dict(source=source, category=category)
            aid, = self.scan(0, [source], **fields)
            self.engine.acknowledge(aid)
            self.assertFalse(self.scan(1, [source], **fields))
            self.assertEqual(self.engine.alerts[aid]['status'], 'acknowledged')

    def test_partial_only_clears_completed(self):
        fw, av = self.scan(0, ['fw', 'av'])
        self.scan(1, completed=['fw', 'av'], status='failed')
        self.assertEqual(self.engine.alerts[fw]['status'], 'open')
        self.scan(2, completed=['fw'], status='partial', errors={'av': 'unavailable'})
        self.assertEqual(self.engine.alerts[fw]['status'], 'resolved')
        self.assertEqual(self.engine.alerts[av]['status'], 'open')
        self.scan(3, completed=['av'], status='partial', errors={'av': 'failed'})
        self.assertEqual(self.engine.alerts[av]['status'], 'open')

    def test_dedup_replay_ack_and_recurrence(self):
        alert, = self.scan(0, ['fw'])
        self.engine.acknowledge(alert)
        self.assertFalse(self.scan(0, ['fw']))
        self.assertFalse(self.scan(90, ['fw'], ['fw']))
        self.assertEqual(self.engine.alerts[alert]['occurrences'], 2)
        self.assertEqual(self.engine.alerts[alert]['status'], 'acknowledged')
        self.scan(89, completed=['fw'])
        self.scan(91, completed=['fw'], device='other')
        self.assertEqual(self.engine.alerts[alert]['status'], 'acknowledged')
        self.scan(92, completed=['fw'])
        self.assertTrue(self.scan(93, ['fw']))

    def test_signature_escalates_and_requires_manual_resolution(self):
        aid, = self.scan(0, ['mal'], category='malware', detectionMethod='anomaly')
        self.assertEqual(self.engine.alerts[aid]['severity'], 'low')
        self.assertEqual(self.scan(1, ['mal'], category='malware', detectionMethod='signature',
                                   confidence='high'), [aid])
        self.assertEqual(self.engine.alerts[aid]['severity'], 'high')
        self.scan(2, completed=['mal'])
        self.assertEqual(self.engine.alerts[aid]['status'], 'open')
        self.engine.resolve(aid)
        self.assertEqual(self.engine.alerts[aid]['status'], 'resolved')
