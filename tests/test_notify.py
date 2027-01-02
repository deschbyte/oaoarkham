import contextlib
import io
import unittest

from arkham import notify, runner
from arkham.collectors.protection_status import CollectorError
from tests.test_runner import RunnerCase


def alert(rule, score, severity):
    return {"ruleId": rule, "riskScore": score, "severity": severity,
            "resourceId": "task:private-name", "evidence": {"command": "secret"}}


class MessageTests(unittest.TestCase):
    def test_worst_alert_leads_and_details_stay_out(self):
        rows = [alert("ARK-BEH-002", 35, "low"), alert("ARK-MAL-001", 80, "high")]
        heading, body = notify.message(rows, runner.TITLES)
        self.assertEqual(heading, "Arkham: 2 alerts, worst is high")
        self.assertEqual(body, "Defender found malware, and 1 more")
        heading, body = notify.message(rows[:1], runner.TITLES)
        self.assertEqual(heading, "Arkham: low alert")
        self.assertEqual(body, "New or changed scheduled task")

    def test_quotes_cannot_end_the_text(self):
        self.assertIn("CreateTextNode('it''s')",
                      notify.popup_command("it's", "x"))

    def test_notifications_turned_off_is_an_error(self):
        for setting in ("Enabled", "Unknown"):
            notify.show("a", "b", lambda _, value=setting: value)
        with self.assertRaises(CollectorError):
            notify.show("a", "b", lambda _: "DisabledForUser")


class RunnerTests(RunnerCase):
    def setUp(self):
        super().setUp()
        self.popups = []
        self.setting = "Enabled"
        machine = self.machine

        def run(command):
            if "ToastNotification" in command:
                self.popups.append(command)
                return self.setting
            return machine(command)
        self.machine = run
        self.pc = machine

    def watch(self, checks):
        calls = []

        def sleep(_):
            calls.append(1)
            if len(calls) == checks:
                raise KeyboardInterrupt
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(KeyboardInterrupt):
                runner.watch(self.folder, "pc", False, self.machine, sleep)
        return out.getvalue()

    def test_watch_pops_up_once_per_alert(self):
        self.pc.firewall = "False"
        self.watch(2)
        self.assertEqual(len(self.popups), 1)
        self.assertIn("A Windows Firewall profile is off", self.popups[0])

    def test_no_alert_means_no_popup(self):
        self.watch(1)
        self.assertEqual(self.popups, [])

    def test_failed_popup_does_not_stop_watching(self):
        self.pc.firewall = "False"
        self.setting = "DisabledForUser"
        out = self.watch(2)
        self.assertIn("Could not show a pop-up", out)
        self.assertIn("A Windows Firewall profile is off", out)

    def test_popup_command(self):
        self.assertEqual(self.main("test-popup")[0], 0)
        self.assertEqual(len(self.popups), 1)
        self.setting = "DisabledForUser"
        code, _, err = self.main("test-popup")
        self.assertEqual(code, 1)
        self.assertIn("notifications are off", err)


if __name__ == "__main__":
    unittest.main()
