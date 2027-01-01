import unittest

from arkham.alerts import AlertEngine


def add(engine, minute, rule, device='pc', tenant='org', surface='endpoint',
        resource='file:x', links=(), method='behavioral'):
    stamp = '2027-01-01T%02d:%02d:00Z' % divmod(minute, 60)
    scope = dict(scanId=rule, deviceId=device, tenantId=tenant)
    finding = dict(scope, observedAt=stamp, source='test', sourceEventId=rule,
                   ruleId=rule, surface=surface, category='behavior', evidence={},
                   detectionMethod=method, confidence='high', resourceId=resource,
                   entities=[dict(id=link, role='related') for link in links])
    summary = dict(scope, completedAt=stamp, status='success', completedRuleIds=[rule])
    return engine.process_scan([finding], summary)[0]


class CorrelationTests(unittest.TestCase):
    def test_links_and_lifecycle(self):
        engine = AlertEngine()
        a = add(engine, 0, 'one')
        b = add(engine, 60, 'two', resource='task:y', links=['file:x'])
        iid = engine.alerts[a]['incidentId']
        self.assertEqual(set(engine.incidents[iid]['alertIds']), {a, b})
        engine.acknowledge(a)
        self.assertEqual(engine.incidents[iid]['status'], 'open')
        engine.acknowledge(b)
        self.assertEqual(engine.incidents[iid]['status'], 'acknowledged')
        engine.resolve(b)
        self.assertFalse(engine.incidents)
        self.assertIsNone(engine.alerts[a]['incidentId'])

    def test_no_window_chaining(self):
        engine = AlertEngine()
        add(engine, 0, 'one')
        add(engine, 45, 'two')
        third = add(engine, 61, 'three')
        self.assertIsNone(engine.alerts[third]['incidentId'])

    def test_trust_boundary(self):
        engine = AlertEngine(verified_entities={('org', 'user:1')})
        add(engine, 0, 'one', links=['user:1'])
        add(engine, 1, 'two', device='other')
        add(engine, 2, 'three', tenant='other', links=['user:1'])
        self.assertFalse(engine.incidents)
        cloud = add(engine, 3, 'four', device=None, surface='cloud', resource='user:1')
        incident = engine.incidents[engine.alerts[cloud]['incidentId']]
        self.assertIsNone(incident['deviceId'])
        self.assertEqual(len(incident['alertIds']), 2)

    def test_bridge_and_anomaly_cap(self):
        engine = AlertEngine()
        add(engine, 1, 'a', method='anomaly')
        add(engine, 2, 'b', resource='task:y', method='anomaly')
        add(engine, 3, 'c', links=['task:y'], method='anomaly')
        incident, = engine.incidents.values()
        self.assertEqual(len(incident['contributingSignals']), 3)
        self.assertEqual(incident['severity'], 'low')
