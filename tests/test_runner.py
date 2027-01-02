import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arkham import baseline, runner  # noqa: E402
from arkham.collectors import event_log as ev  # noqa: E402
from arkham.collectors import indicators as ind  # noqa: E402
from arkham.collectors import persistence as p  # noqa: E402
from arkham.collectors import protection_status as ps  # noqa: E402
from arkham.ioc import RULES as IOC_RULES  # noqa: E402

NOW = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc)
LOG_CLEARED = (
    '<Event><System><EventID>1102</EventID>'
    '<TimeCreated SystemTime="2027-01-01T14:00:00.0Z"/>'
    '<EventRecordID>1</EventRecordID></System></Event>')


class Machine:
    """Stands in for PowerShell."""

    def __init__(self):
        self.firewall = "True"
        self.startup = []
        self.security = []
        self.defender = []
        self.sysmon = []
        self.denied = set()
        self.commands = []

    def add_startup(self, name, command="x.exe"):
        self.startup.append(
            {"Location": "HKCU:\\Run", "Name": name, "Command": command})

    def __call__(self, command):
        self.commands.append(command)
        fixed = {
            ps.DEFENDER_COMMAND: {
                "AMRunningMode": "Normal", "RealTimeProtectionEnabled": True,
                "AntivirusSignatureAge": 0},
            ps.FIREWALL_COMMAND: [{"Name": "Public", "Enabled": self.firewall}],
            p.CONTEXT_COMMAND: {"Sid": "S-1-5-21-1", "Elevated": True},
            p.SERVICE_COMMAND: [
                {"Name": "a", "PathName": "a.exe", "StartName": "LocalSystem"}],
            p.TASK_COMMAND: [{"Path": "\\a", "User": "SYSTEM",
                              "RunLevel": "Highest", "Actions": "a.exe"}],
            p.STARTUP_COMMAND: list(self.startup),
            p.ADMIN_COMMAND: [{"Sid": "S-1-5-21-1-500", "Name": "admin"}],
            ind.CONNECTION_COMMAND: [
                {"Address": "203.0.113.5", "Port": 443, "Process": "evil"}],
            ind.DNS_COMMAND: [],
            ind.PROGRAM_COMMAND: [],
        }
        if command in fixed:
            return fixed[command]
        log = next(name for name in ev.LOGS if f"'{name}'" in command)
        if log in self.denied:
            raise ps.CollectorError("denied")
        rows = {ev.SECURITY: self.security, ev.SYSMON: self.sysmon,
                ev.DEFENDER: self.defender}.get(log, [])
        after = re.search(r"\$after=\[long\](\d+)", command)
        page = rows[int(after.group(1)):] if after else []
        return {"Newest": len(rows), "Last": len(rows) if page else 0,
                "Events": page}


class RunnerCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "data"
        self.machine = Machine()
        self.minute = 0

    def scan(self, **kwargs):
        self.minute += 1
        return runner.scan(self.folder, "pc", run=self.machine,
                           now=NOW + timedelta(minutes=self.minute), **kwargs)

    def alerts(self):
        return runner.open_engine(self.folder).alerts

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = runner.main(["--data-dir", str(self.folder), *args],
                               run=self.machine)
        return code, out.getvalue(), err.getvalue()


class ScanTests(RunnerCase):
    def test_first_scan_learns_and_saves_state(self):
        self.machine.add_startup("existing")
        result = self.scan()
        self.assertEqual(result["alerts"], [])
        self.assertEqual(len(result["learned"]), 4)
        self.assertEqual({f.name for f in self.folder.iterdir()}, {
            "alerts.json", "baseline.json", "events.json", "arkham.lock"})
        self.assertEqual(self.scan()["learned"], [])

    def test_change_alerts_once_until_accepted(self):
        self.scan()
        self.machine.add_startup("new")
        alert, = self.scan()["alerts"]
        self.assertEqual(self.scan()["alerts"], [])
        runner.change_alert(self.folder, "accept", alert["alertId"][:8],
                            runner.review_code(alert))
        self.assertEqual(self.alerts()[alert["alertId"]]["status"], "resolved")
        self.assertEqual(self.scan()["alerts"], [])
        self.machine.startup[0]["Command"] = "evil.exe"
        self.assertEqual(len(self.scan()["alerts"]), 1)

    def test_accept_uses_what_the_alert_showed(self):
        self.scan()
        self.machine.add_startup("new")
        alert, = self.scan()["alerts"]
        self.machine.startup[0]["Command"] = "swapped.exe"
        runner.change_alert(self.folder, "accept", alert["alertId"],
                            runner.review_code(alert))
        self.assertEqual(len(self.scan()["alerts"]), 1)

    def test_accept_refuses_a_value_that_was_not_reviewed(self):
        self.scan()
        self.machine.add_startup("new")
        alert, = self.scan()["alerts"]
        aid, reviewed = alert["alertId"], runner.review_code(alert)
        self.assertIn(reviewed, runner.describe(alert))
        self.machine.startup[0]["Command"] = "swapped.exe"
        self.scan()
        before = (self.folder / "baseline.json").read_bytes()
        for code in (reviewed, ""):
            with self.assertRaises(runner.ArkhamError):
                runner.change_alert(self.folder, "accept", aid, code)
        self.assertEqual((self.folder / "baseline.json").read_bytes(), before)
        current = self.alerts()[aid]
        self.assertEqual(current["status"], "open")
        runner.change_alert(self.folder, "accept", aid,
                            runner.review_code(current))
        self.assertEqual(self.scan()["alerts"], [])

    def test_accept_can_be_retried_if_saving_the_alert_fails(self):
        self.scan()
        self.machine.add_startup("new")
        alert, = self.scan()["alerts"]
        aid, code = alert["alertId"], runner.review_code(alert)
        with mock.patch.object(runner.StoredAlertEngine, "save",
                               side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                runner.change_alert(self.folder, "accept", aid, code)
        saved = baseline.load(str(self.folder / "baseline.json"))
        self.assertIn(alert["resourceId"],
                      saved[alert["evidence"]["baselineKind"]])
        self.assertEqual(self.alerts()[aid]["status"], "open")
        self.assertEqual(self.scan()["alerts"], [])
        runner.change_alert(self.folder, "accept", aid, code)
        self.assertEqual(self.alerts()[aid]["status"], "resolved")
        self.assertEqual(self.scan()["alerts"], [])

    def test_protection_alert_resolves_itself(self):
        self.machine.firewall = "False"
        alert, = self.scan()["alerts"]
        self.machine.firewall = "True"
        self.scan()
        self.assertEqual(self.alerts()[alert["alertId"]]["status"], "resolved")

    def test_acknowledgement_survives(self):
        self.machine.firewall = "False"
        alert, = self.scan()["alerts"]
        runner.change_alert(self.folder, "ack", alert["alertId"][:8])
        self.assertEqual(self.scan()["alerts"], [])
        self.assertEqual(self.alerts()[alert["alertId"]]["status"],
                         "acknowledged")

    def test_history_is_only_read_when_asked(self):
        self.machine.security = [LOG_CLEARED]
        self.assertEqual(self.scan()["alerts"], [])
        # A saved position wins, so history cannot be replayed by accident.
        self.assertEqual(self.scan(history=True)["alerts"], [])
        self.folder = self.folder.parent / "other"
        alert, = self.scan(history=True)["alerts"]
        self.assertEqual(alert["ruleId"], ev.LOG_CLEARED)

    def test_history_reads_a_log_added_by_an_update(self):
        self.scan()
        path = self.folder / "events.json"
        state = json.loads(path.read_text(encoding="utf-8"))
        del state["cursors"][ev.DEFENDER]
        path.write_text(json.dumps(state), encoding="utf-8")
        self.machine.defender = [LOG_CLEARED.replace("1102", "1116")]
        self.machine.security = []
        alert, = self.scan(history=True)["alerts"]
        self.assertEqual(alert["ruleId"], ev.MALWARE_FOUND)
        self.assertIn("Defender found malware", runner.describe(alert))

    def test_events_are_read_again_if_alerts_were_not_saved(self):
        self.scan()
        self.machine.security = [LOG_CLEARED]
        with mock.patch.object(runner.StoredAlertEngine, "save",
                               side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.scan(parts=("events",))
        self.assertEqual(len(self.scan(parts=("events",))["alerts"]), 1)

    def test_damaged_state_stops_the_scan_and_is_kept(self):
        self.scan()
        for name in ("alerts.json", "baseline.json", "events.json"):
            with self.subTest(name=name):
                path = self.folder / name
                good = path.read_text(encoding="utf-8")
                path.write_text("{}", encoding="utf-8")
                with self.assertRaises(
                        (runner.ArkhamError, baseline.BaselineError)):
                    self.scan()
                self.assertEqual(path.read_text(encoding="utf-8"), "{}")
                path.write_text(good, encoding="utf-8")

    def write_list(self, text):
        self.folder.mkdir(parents=True, exist_ok=True)
        (self.folder / "indicators.txt").write_text(text, encoding="utf-8")

    def test_known_bad_address_alerts_once(self):
        self.write_list("# my list\nip:203.0.113.5\n")
        result = self.scan()
        alert, = result["alerts"]
        self.assertEqual(alert["ruleId"], IOC_RULES["ip"])
        self.assertIn("evil, port 443", runner.describe(alert))
        self.assertEqual(result["coverage"]["indicators"], {})
        runner.change_alert(self.folder, "ack", alert["alertId"])
        self.assertEqual(self.scan()["alerts"], [])

    def test_sysmon_lookup_is_matched(self):
        self.write_list("domain:bad.example\n")
        self.scan()
        self.machine.sysmon = [LOG_CLEARED.replace("1102", "22").replace(
            "</Event>", '<EventData><Data Name="QueryName">bad.example</Data>'
            "</EventData></Event>")]
        alert, = self.scan(parts=("events",))["alerts"]
        self.assertEqual(alert["ruleId"], IOC_RULES["domain"])

    def test_missing_or_broken_list_is_a_warning(self):
        self.machine.firewall = "False"
        result = self.scan()
        self.assertEqual(len(result["alerts"]), 1)
        self.assertIn("there is no list", str(result["coverage"]["indicators"]))
        self.write_list("ip:203.0.113.5\nnot an indicator\n")
        result = self.scan()
        self.assertEqual(result["alerts"], [])
        self.assertIn("line 2", str(result["coverage"]["indicators"]))

    def test_quick_checks_skip_hashing_programs(self):
        self.write_list("ip:203.0.113.5\n")
        self.scan(parts=runner.QUICK_PARTS)
        self.assertIn(ind.CONNECTION_COMMAND, self.machine.commands)
        self.assertNotIn(ind.PROGRAM_COMMAND, self.machine.commands)

    def test_only_one_command_at_a_time(self):
        with mock.patch.object(runner, "LOCK_WAIT_SECONDS", 0):
            with runner.locked(self.folder):
                with self.assertRaises(runner.Busy):
                    self.scan()
            self.scan()

    def test_missing_checks_are_reported(self):
        self.machine.denied = {ev.SECURITY, ev.SYSMON}
        coverage = self.scan()["coverage"]
        self.assertEqual(coverage["protection"], {})
        rules = {r for group in coverage["events"].values() for r in group}
        self.assertIn(ev.LOGON_BURST, rules)
        self.assertTrue(any("administrator" in r for r in coverage["events"]))


class CommandTests(RunnerCase):
    def test_scan_list_and_resolve(self):
        self.machine.firewall = "False"
        code, out, _ = self.main("scan")
        self.assertEqual(code, 0)
        self.assertIn("A Windows Firewall profile is off", out)
        self.assertIn("1 new or reopened alerts, 1 open in total.", out)
        aid, = self.alerts()
        self.assertIn(aid[:8], self.main("alerts")[1])
        self.assertEqual(self.main("resolve", aid[:8])[0], 0)
        self.assertIn("0 unresolved alerts.", self.main("alerts")[1])

    def test_mistakes_give_a_message(self):
        self.machine.firewall = "False"
        self.main("scan")
        aid, = self.alerts()
        for args in (("ack", "zzzz"), ("ack", ""), ("accept", aid, "x")):
            with self.subTest(args=args):
                code, _, err = self.main(*args)
                self.assertEqual(code, 1)
                self.assertIn("Arkham stopped", err)

    def test_control_characters_are_not_printed(self):
        self.scan()
        self.machine.add_startup("bad\x1b[2J\rname", "evil\x1b[1A.exe")
        alert, = self.scan()["alerts"]
        text = runner.describe(alert)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)

    def test_changes_that_can_be_accepted_are_shown_in_full(self):
        self.scan()
        command = "a.exe " + "x" * 5000 + "\x1b --hidden-at-the-end"
        self.machine.add_startup("long", command)
        alert, = self.scan()["alerts"]
        text = runner.describe(alert)
        self.assertIn("x" * 5000 + "\\x1b --hidden-at-the-end", text)
        self.assertNotIn("...", text)

    def test_every_rule_has_a_title(self):
        rules = (set(ev.RULES) | {r[0] for r in p.RULES.values()}
                 | set(IOC_RULES.values()))
        self.assertEqual(set(runner.TITLES), rules | set(runner.STATE_RULES))

    def test_watch_runs_full_then_events_only(self):
        counts = []

        def sleep(_):
            counts.append(len(self.machine.commands))
            if len(counts) == 2:
                raise KeyboardInterrupt
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                runner.watch(self.folder, "pc", False, self.machine, sleep)
        self.assertEqual(counts[1] - counts[0], len(ev.LOGS))
        self.assertGreater(counts[0], len(ev.LOGS))

    def test_watch_survives_a_failed_check(self):
        calls = []

        def sleep(_):
            calls.append(1)
            if len(calls) == 2:
                raise KeyboardInterrupt
        out = io.StringIO()
        with mock.patch.object(runner, "scan", side_effect=OSError("disk full")), \
                contextlib.redirect_stdout(out):
            with self.assertRaises(KeyboardInterrupt):
                runner.watch(self.folder, "pc", False, self.machine, sleep)
        self.assertEqual(out.getvalue().count("will be retried"), 2)


if __name__ == "__main__":
    unittest.main()
