import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from arkham.ioc import check_list, main


class ListCheckTests(unittest.TestCase):
    def test_normalized_counts(self):
        report = check_list([' # note', '', 'domain:EXAMPLE.test.', 'domain:example.test',
                             'ip:192.0.2.1', 'ip:::ffff:192.0.2.1', 'sha256:' + 'a' * 64])
        self.assertTrue(report['valid'])
        self.assertEqual(report['counts'], {'domain': 1, 'file': 1, 'ip': 1})
        self.assertEqual(report['duplicates'], 2)
        self.assertEqual(report['unique'], 3)

    def test_empty_or_malformed(self):
        self.assertFalse(check_list(['# comment'])['valid'])
        report = check_list(['ip:192.0.2.1'] + ['private-data'] * 15)
        self.assertFalse(report['valid'])
        self.assertEqual(report['invalid'], 15)
        self.assertEqual(report['firstInvalidLines'], list(range(2, 12)))
        self.assertNotIn('private-data', str(report))

    def test_cli_does_not_echo_values_or_modify_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'list.txt'
            path.write_text('domain:private.example\n', encoding='utf-8-sig')
            before = path.read_bytes()
            with redirect_stdout(io.StringIO()) as output:
                main(['--check', str(path)])
            self.assertTrue(json.loads(output.getvalue())['valid'])
            self.assertNotIn('private.example', output.getvalue())
            self.assertEqual(path.read_bytes(), before)
            path.write_text('bad\n', encoding='utf-8')
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(['--check', str(path)])
            self.assertEqual(error.exception.code, 1)

    def test_existing_compare_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'list.txt'
            path.write_text('domain:example.test\n', encoding='utf-8')
            with redirect_stdout(io.StringIO()) as output:
                main([str(path), str(path)])
            result = json.loads(output.getvalue())
            self.assertEqual(result['findings'][0]['resourceId'], 'domain:example.test')
