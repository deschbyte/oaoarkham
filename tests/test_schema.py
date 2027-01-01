import unittest

from arkham.schema import (dedup_key, severity_for, validate_alert, validate_finding,
                           validate_incident, validate_scan_summary)

NOW = '2027-01-01T15:00:00Z'
SIGNAL = dict(deviceId='d', source='status', ruleId='firewall', resourceId='service:fw',
              category='protection_health', surface='endpoint', confidence='high',
              evidence={'enabled': False}, detectionMethod='behavioral')
FINDING = dict(SIGNAL, sourceEventId='1', scanId='s', observedAt=NOW)
SCORED = dict(firstSeen=NOW, lastSeen=NOW, status='open', riskScore=70,
              contributingSignals=['status:1'])
ALERT = dict(SIGNAL, **SCORED, alertId='a', lastScanId='s', title='Firewall off',
             recommendation='Check protection settings.', occurrences=1)


class ContractTests(unittest.TestCase):
    def test_defaults_and_copy(self):
        result = validate_finding(FINDING)
        self.assertEqual(result['entities'], [])
        self.assertEqual(result['schemaVersion'], '0.3')
        self.assertIsNot(result['evidence'], SIGNAL['evidence'])

    def test_cloud_namespace(self):
        cloud = validate_finding(dict(FINDING, surface='cloud', deviceId=None,
                                      tenantId='d', entities=[{'id': 'user:1', 'role': 'actor'}]))
        self.assertNotEqual(dedup_key(cloud), dedup_key(FINDING))

    def test_invalid_findings(self):
        for field, value in [('deviceId', None), ('surface', 'other'), ('confidence', 'sure'),
                             ('riskScore', 10), ('resourceId', 'file:'), ('scanId', ''),
                             ('entities', [{'id': 'user:a'}]), ('observedAt', NOW[:-1]),
                             ('evidence', {'x': float('nan')}), ('schemaVersion', '0.2')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_finding(dict(FINDING, **{field: value}))

    def test_scan(self):
        summary = dict(scanId='s', deviceId='d', completedAt=NOW, status='failed', completedRuleIds=[])
        self.assertEqual(validate_scan_summary(summary)['status'], 'failed')
        with self.assertRaises(ValueError):
            validate_scan_summary(dict(summary, completedRuleIds='firewall'))

    def test_bands(self):
        self.assertEqual([severity_for(n) for n in (9, 10, 40, 70, 90)],
                         ['informational', 'low', 'medium', 'high', 'critical'])
        for invalid in (False, 1.5, -1, 101):
            with self.assertRaises(ValueError):
                severity_for(invalid)

    def test_alert_constraints(self):
        self.assertEqual(validate_alert(ALERT)['severity'], 'high')
        for change in [dict(severity='low'), dict(occurrences=0), dict(detectionMethod='anomaly'),
                       dict(lastSeen='2027-01-01T15:00:00+01:00')]:
            with self.assertRaises(ValueError):
                validate_alert(dict(ALERT, **change))

    def test_incident(self):
        incident = dict(SCORED, tenantId='t', incidentId='i', alertIds=['a', 'b'])
        self.assertEqual(validate_incident(incident)['severity'], 'high')
        with self.assertRaises(ValueError):
            validate_incident(dict(incident, alertIds=['a', 'a']))
