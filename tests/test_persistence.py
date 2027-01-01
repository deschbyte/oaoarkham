import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arkham import baseline  # noqa: E402
from arkham.alerts import AlertEngine  # noqa: E402
from arkham.collectors import persistence as p  # noqa: E402
from arkham.collectors import protection_status as ps  # noqa: E402
from arkham.schema import validate_finding, validate_scan_summary  # noqa: E402

NOW = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc)


def service(name="Spooler", path="C:\\spoolsv.exe"):
    return {"Name": name, "PathName": path, "StartName": "LocalSystem"}


def startup(name, command="x.exe"):
    return {"Location": "HKCU:\\Run", "Name": name, "Command": command}


def machine(**overrides):
    data = {
        "context": {"Sid": "S-1-5-21-1", "Elevated": True},
        "service": [service()],
        "task": [{"Path": "\\Updater", "User": "SYSTEM",
                  "RunLevel": "Highest", "Actions": "u.exe "}],
        "startup": [],
        "admin": [{"Sid": "S-1-5-21-1-500", "Name": "Administrator"}],
    }
    data.update(overrides)
    return data


def scan(data, base=None):
    def run(command):
        commands = {p.CONTEXT_COMMAND: "context"}
        commands.update({rule[1]: kind for kind, rule in p.RULES.items()})
        value = data[commands[command]]
        if isinstance(value, Exception):
            raise value
        return value
    return p.collect("device-001", base, run=run, now=NOW)


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.base = scan(machine())[2]

    def test_first_scan_learns_without_findings(self):
        findings, summary, base, _ = scan(machine())
        self.assertEqual(findings, [])
        self.assertEqual(len(summary["learnedRuleIds"]), 4)
        self.assertEqual(len(base), 4)

    def test_unchanged_machine_is_quiet(self):
        findings, summary, base, _ = scan(machine(), self.base)
        self.assertEqual(findings, [])
        self.assertEqual(summary["learnedRuleIds"], [])
        self.assertEqual(base, self.base)

    def test_new_item_of_every_kind_is_reported(self):
        data = machine()
        data["service"].append(service("Evil", "C:\\evil.exe"))
        data["task"].append({"Path": "\\Evil", "User": None,
                             "RunLevel": "Limited", "Actions": "evil.exe "})
        data["startup"].append(startup("Evil"))
        data["admin"].append({"Sid": "S-1-5-21-1-1001", "Name": "eve"})
        findings = scan(data, self.base)[0]
        self.assertEqual({f["resourceId"] for f in findings}, {
            "service:evil", "task:\\evil", "startup:hkcu:\\run\\evil",
            "admin:s-1-5-21-1-1001"})

    def test_changed_service_path_is_reported(self):
        data = machine(service=[service(path="C:\\evil.exe")])
        finding = scan(data, self.base)[0][0]
        self.assertEqual(finding["evidence"]["changedFields"], ["command"])

    def test_removed_item_is_not_reported(self):
        data = machine(service=[service("Other")])
        base = scan(machine(service=[service(), service("Other")]))[2]
        self.assertEqual(scan(data, base)[0], [])

    def test_change_repeats_until_accepted(self):
        data = machine(startup=[startup("New")])
        findings, _, base, current = scan(data, self.base)
        self.assertEqual(len(findings), 1)
        findings = scan(data, base)[0]
        self.assertEqual(len(findings), 1)
        accepted = baseline.accept(
            base, current, findings[0]["evidence"]["baselineKind"],
            findings[0]["resourceId"])
        self.assertEqual(scan(data, accepted)[0], [])
        self.assertEqual(len(scan(data, base)[0]), 1)

    def test_per_user_service_suffix(self):
        base = scan(machine(service=[service("CDPUserSvc_1a2b3")]))[2]
        same = machine(service=[service("CDPUserSvc_9f8e7")])
        self.assertEqual(scan(same, base)[0], [])
        fake = machine(service=[service("CDPUserSvc_9f8e7"),
                                service("CDPUserSvc_beef", "C:\\evil.exe")])
        self.assertEqual(len(scan(fake, base)[0]), 1)

    def test_other_privilege_level_gets_its_own_baseline(self):
        data = machine(context={"Sid": "S-1-5-21-1", "Elevated": False},
                       service=[service("Different")])
        findings, _, base, _ = scan(data, self.base)
        self.assertEqual(findings, [])
        self.assertEqual(len(base), 8)

    def test_failed_or_empty_check_is_not_completed(self):
        for bad in (p.CollectorError("denied"), [], None, [{"Name": 1}]):
            with self.subTest(bad=bad):
                findings, summary, base, _ = scan(
                    machine(service=bad), self.base)
                self.assertEqual(findings, [])
                self.assertEqual(summary["status"], "partial")
                self.assertNotIn("ARK-BEH-001", summary["completedRuleIds"])
                self.assertEqual(base, self.base)

    def test_unknown_user_fails_the_scan(self):
        data = machine(context=p.CollectorError("denied"))
        _, summary, base, _ = scan(data, self.base)
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(base, self.base)


class ContractTests(unittest.TestCase):
    def test_odd_names_pass_the_schema(self):
        base = scan(machine())[2]
        data = machine(startup=[startup(""), startup("evil "), startup("evil")])
        findings, summary, _, _ = scan(data, base)
        self.assertEqual(len({f["resourceId"] for f in findings}), 3)
        for finding in findings:
            validate_finding(finding)
        validate_scan_summary(summary)

    def test_persistence_findings_become_alerts(self):
        base = scan(machine())[2]
        findings, summary, _, _ = scan(
            machine(startup=[startup("Evil")]), base)
        engine = AlertEngine()
        ids = engine.process_scan(findings, summary)
        self.assertEqual(len(ids), 1)
        self.assertEqual(engine.alerts[ids[0]]["severity"], "low")

    def test_protection_findings_become_alerts(self):
        def run(command):
            if command == ps.DEFENDER_COMMAND:
                return {"AMRunningMode": "Normal", "AntivirusSignatureAge": 30,
                        "RealTimeProtectionEnabled": False}
            return [{"Name": "Public", "Enabled": "False"}]
        findings, summary = ps.collect("device-001", run=run, now=NOW)
        ids = AlertEngine().process_scan(findings, summary)
        self.assertEqual(len(ids), 3)


if __name__ == "__main__":
    unittest.main()
