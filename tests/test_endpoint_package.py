import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from tools.build_endpoint import build, FILES


class EndpointPackageTests(unittest.TestCase):
    def test_repeatable_runtime_only(self):
        with TemporaryDirectory() as folder:
            app = Path(folder) / 'arkham.pyz'
            first = build(app)
            self.assertEqual(first, build(app))
            with ZipFile(app) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(set(archive.namelist()),
                                 set(FILES) | {'__main__.py', 'arkham/__init__.py'})
                self.assertFalse(any(n.endswith(('.key', '.json', '.txt', '.ps1'))
                                     for n in archive.namelist()))

    def test_runs_outside_checkout_with_fresh_profile(self):
        with TemporaryDirectory() as folder:
            base = Path(folder)
            app = base / 'Client Apps' / 'Arkham.pyz'
            build(app)
            profile = base / 'New User'
            profile.mkdir()
            result = subprocess.run(
                [sys.executable, '-I', '-B', str(app), 'alerts'],
                cwd=profile, env=dict(os.environ, LOCALAPPDATA=str(profile)),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('0 unresolved alerts', result.stdout)
            self.assertTrue((profile / 'Arkham' / 'arkham.lock').exists())
            self.assertEqual(list(app.parent.iterdir()), [app])
