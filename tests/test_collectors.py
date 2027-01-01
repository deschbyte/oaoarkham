import os
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arkham.collectors import protection_status as ps  # noqa: E402

NOW = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc)


def defender(mode="Normal", realtime=True, age=0):
    return {"AMRunningMode": mode, "RealTimeProtectionEnabled": realtime,
            "AntivirusSignatureAge": age}


def firewall(**overrides):
    states = {"Domain": "True", "Private": "True", "Public": "True", **overrides}
    return [{"Name": n, "Enabled": e} for n, e in states.items()]


def scan(defender_data=None, firewall_data=None):
    def run(command):
        data = (defender_data or defender()) if command == ps.DEFENDER_COMMAND \
            else (firewall_data or firewall())
        if isinstance(data, Exception):
            raise data
        return data
    return ps.collect("device-001", run=run, now=NOW)


class CollectTests(unittest.TestCase):
    def test_healthy_machine(self):
        findings, summary = scan()
        self.assertEqual(findings, [])
        self.assertEqual(summary["status"], "success")
        self.assertEqual(
            summary["completedRuleIds"],
            [ps.RULE_REALTIME, ps.RULE_DEFINITIONS, ps.RULE_FIREWALL])

    def test_realtime_off_has_the_contract_fields(self):
        findings, summary = scan(defender(realtime=False))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["ruleId"], ps.RULE_REALTIME)
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["observedAt"], "2027-01-01T15:00:00Z")
        self.assertEqual(finding["scanId"], summary["scanId"])
        self.assertEqual(set(finding), {
            "scanId", "deviceId", "source", "sourceEventId", "observedAt",
            "surface", "category", "detectionMethod", "ruleId", "resourceId",
            "entities", "confidence", "evidence"})

    def test_passive_defender_is_not_a_problem(self):
        findings, _ = scan(defender("Passive Mode", realtime=False, age=90))
        self.assertEqual(findings, [])

    def test_stopped_defender_is_medium_confidence(self):
        findings, _ = scan(defender("Not running", realtime=False))
        self.assertEqual([f["confidence"] for f in findings], ["medium"])

    def test_definition_age_limit(self):
        self.assertEqual(scan(defender(age=7))[0], [])
        self.assertEqual([f["ruleId"] for f in scan(defender(age=8))[0]],
                         [ps.RULE_DEFINITIONS])

    def test_each_disabled_firewall_profile_is_reported(self):
        findings, _ = scan(
            firewall_data=firewall(Public="False", Private="False"))
        self.assertEqual([f["resourceId"] for f in findings],
                         ["firewall:private", "firewall:public"])
        self.assertEqual(len({f["sourceEventId"] for f in findings}), 2)

    def test_failed_source_is_not_marked_completed(self):
        findings, summary = scan(ps.CollectorError("denied"))
        self.assertEqual(findings, [])
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(summary["completedRuleIds"], [ps.RULE_FIREWALL])
        self.assertIn(ps.RULE_REALTIME, summary["errors"])

    def test_everything_failing(self):
        error = ps.CollectorError("denied")
        _, summary = scan(error, error)
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["completedRuleIds"], [])

    def test_unexpected_data_is_not_treated_as_healthy(self):
        _, summary = scan({"AMRunningMode": None},
                          firewall(Public="NotConfigured"))
        self.assertEqual(summary["status"], "failed")


class PowerShellTests(unittest.TestCase):
    def run_with(self, **kwargs):
        with mock.patch.object(ps.subprocess, "run", **kwargs):
            return ps.run_powershell("Get-Thing")

    def result(self, code=0, out="", err=""):
        return subprocess.CompletedProcess([], code, out, err)

    def test_parses_json(self):
        self.assertEqual(
            self.run_with(return_value=self.result(out='{"a": 1}')), {"a": 1})

    def test_error_text_is_short(self):
        denied = ('New-Object : Exception calling ".ctor" with "1" '
                  'argument(s): "Attempted to perform an unauthorized '
                  'operation."\nAt line:1 char:258\n+ ... on=$true;\n'
                  '    + CategoryInfo : InvalidOperation')
        for stderr, expected in (
            (denied, "Attempted to perform an unauthorized operation."),
            ("Get-Thing : Not found\nAt line:1 char:1", "Get-Thing : Not found"),
            ("", "PowerShell failed"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(ps.CollectorError) as caught:
                    self.run_with(return_value=self.result(1, err=stderr))
                self.assertEqual(str(caught.exception), expected)

    def test_failures_become_collector_errors(self):
        for kwargs in (
            {"return_value": self.result(code=1, err="denied")},
            {"return_value": self.result(out="")},
            {"side_effect": FileNotFoundError()},
            {"side_effect": subprocess.TimeoutExpired("powershell", 60)},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ps.CollectorError):
                    self.run_with(**kwargs)


if __name__ == "__main__":
    unittest.main()
