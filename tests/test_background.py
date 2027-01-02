import os
import subprocess
import sys
import unittest
from unittest import mock

from arkham import runner
from arkham.collectors import protection_status as ps
from tests.test_runner import RunnerCase


class EnvironmentTests(unittest.TestCase):
    def test_user_settings_do_not_reach_powershell(self):
        done = subprocess.CompletedProcess([], 0, "1", "")
        planted = {"COR_PROFILER": "x", "PSModulePath": "x",
                   "SystemRoot": "planted", "COMPUTERNAME": "PC"}
        with mock.patch.dict(os.environ, planted), \
                mock.patch.object(ps.subprocess, "run",
                                  return_value=done) as call:
            ps.run_powershell("Get-Thing")
        env = call.call_args.kwargs["env"]
        self.assertEqual(env["COMPUTERNAME"], "PC")
        self.assertNotIn("COR_PROFILER", env)
        self.assertNotIn("PSModulePath", env)
        self.assertNotIn("planted", str(call.call_args))

    @unittest.skipUnless(os.name == "nt", "needs Windows")
    def test_real_powershell_still_runs(self):
        modules = ps.run_powershell(
            "ConvertTo-Json -Compress -InputObject $env:PSModulePath")
        self.assertTrue(modules.lower().endswith(r"\v1.0\modules"), modules)


class WindowlessTests(RunnerCase):
    def watch_without_window(self, error):
        with mock.patch.object(sys, "stdout", None), \
                mock.patch.object(sys, "stderr", None), \
                mock.patch.object(runner, "watch", side_effect=error), \
                mock.patch.object(runner, "show") as show:
            code = runner.main(["--data-dir", str(self.folder), "watch"],
                               run=self.machine)
            sys.stdout.close()
        text = (self.folder / "watch.log").read_text(encoding="utf-8")
        return code, text, show

    def test_output_goes_to_the_log(self):
        code, text, show = self.watch_without_window(KeyboardInterrupt)
        self.assertEqual(code, 0)
        self.assertIn("Started 2", text)
        show.assert_not_called()

    def test_stopping_on_an_error_is_logged_and_shown(self):
        code, text, show = self.watch_without_window(
            runner.ArkhamError("damaged"))
        self.assertEqual(code, 1)
        self.assertIn("Arkham stopped: damaged", text)
        show.assert_called_once()

    def test_large_log_is_replaced(self):
        self.folder.mkdir()
        (self.folder / "watch.log").write_text("old" * 10, encoding="utf-8")
        with mock.patch.object(runner, "MAX_LOG_BYTES", 5):
            runner.open_log(self.folder).close()
        self.assertEqual((self.folder / "watch.log").stat().st_size, 0)
        self.assertTrue((self.folder / "watch.old.log").exists())


if __name__ == "__main__":
    unittest.main()
