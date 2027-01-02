import tempfile
import unittest
from pathlib import Path

from arkham.alerts import AlertEngine
from arkham.ioc import IndicatorIndex, canonical


class IndicatorTests(unittest.TestCase):
    def test_exact_names_only(self):
        index = IndicatorIndex(['domain:TeSt.Example.'])
        self.assertFalse(index.match(['domain:x.test.example', 'domain:test.example.org']))
        self.assertEqual(index.match(['domain:test.example', 'domain:test.example.']),
                         ['domain:test.example'])

    def test_addresses(self):
        index = IndicatorIndex(['ip:192.0.2.3', 'ip:2001:0db8::1'])
        self.assertEqual(index.match(['ip:::ffff:192.0.2.3', 'ip:2001:db8::1']),
                         ['ip:192.0.2.3', 'ip:2001:db8::1'])

    def test_hash_and_bom(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'indicators.txt'
            path.write_text('# source\n\nsha256:' + 'AB' * 32, encoding='utf-8-sig')
            index = IndicatorIndex.load(path)
        self.assertEqual(index.match(['file:' + 'ab' * 32]), ['file:' + 'ab' * 32])

    def test_invalid_values(self):
        for raw in ('domain:*.example', 'domain:x..example', 'domain:192.0.2.1',
                    'ip:192.0.2.0/24', 'ip:fe80::1%eth0', 'sha256:abc', 'domain:x.example/a'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                canonical(raw)
        with self.assertRaises(ValueError):
            IndicatorIndex(['# empty'])
        with self.assertRaisesRegex(ValueError, 'line 2'):
            IndicatorIndex(['ip:192.0.2.1']).match(['ip:192.0.2.1', 'invalid'])

    def test_engine_and_replay(self):
        data = ['sha256:' + 'af' * 32, 'ip:192.0.2.1', 'domain:x.example']
        index = IndicatorIndex(data)
        rows, summary = index.collect('pc', data + data, scan_id='one',
                                      observed_at='2027-01-01T00:00:00Z')
        engine = AlertEngine()
        self.assertEqual(len(engine.process_scan(rows, summary)), 3)
        self.assertFalse(engine.process_scan(rows, summary))
        self.assertTrue(all(a['occurrences'] == 1 for a in engine.alerts.values()))
