import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from arkham.alerts import AlertEngine
from arkham.collectors import indicators as ind
from arkham.ioc import RULES, IndicatorIndex

NOW = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc)
BAD_IP = {"Address": "203.0.113.5", "Port": 443, "Process": "evil"}


def collect(part, lines, connections=(), names=(), programs=()):
    data = {ind.CONNECTION_COMMAND: connections, ind.DNS_COMMAND: names,
            ind.PROGRAM_COMMAND: programs}

    def run(command):
        value = data[command]
        if isinstance(value, Exception):
            raise value
        return list(value) if isinstance(value, tuple) else value
    return ind.collect("pc", IndicatorIndex(lines), part, run=run, now=NOW)


class NetworkTests(unittest.TestCase):
    LIST = ["ip:203.0.113.5", "domain:bad.example"]

    def test_matches_say_where_they_were_seen(self):
        findings, summary = collect(
            "network", self.LIST, [BAD_IP, BAD_IP],
            ["bad.example", "good.example", "_ldap._tcp.example"])
        self.assertEqual({f["resourceId"]: f["evidence"]["seenIn"]
                          for f in findings}, {
            "ip:203.0.113.5": ["evil, port 443"],
            "domain:bad.example": ["Windows DNS cache"]})
        self.assertEqual(summary["status"], "success")
        self.assertEqual(len(AlertEngine().process_scan(findings, summary)), 2)

    def test_nothing_known_bad_is_quiet(self):
        findings, summary = collect("network", self.LIST, [], ["good.example"])
        self.assertEqual(findings, [])
        self.assertEqual(summary["completedRuleIds"],
                         [RULES["ip"], RULES["domain"]])

    def test_both_checks_failing_is_a_failed_scan(self):
        denied = ind.CollectorError("denied")
        findings, summary = collect("network", self.LIST, denied, denied)
        self.assertEqual(findings, [])
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["completedRuleIds"], [])
        self.assertEqual(set(summary["errors"]),
                         {RULES["ip"], RULES["domain"]})

    def test_malformed_address_is_reduced_coverage(self):
        findings, summary = collect(
            "network", self.LIST, [{"Address": "nonsense"}, {}, BAD_IP])
        self.assertEqual(len(findings), 1)
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(list(summary["reducedCoverage"]), [RULES["ip"]])

    def test_ipv6_zone_is_not_malformed(self):
        findings, summary = collect(
            "network", ["ip:fe80::1"], [{**BAD_IP, "Address": "fe80::1%12"}])
        self.assertEqual(len(findings), 1)
        self.assertEqual(summary["status"], "success")

    def test_one_failed_check_does_not_hide_the_other(self):
        for broken in (ind.CollectorError("denied"), None, [1]):
            with self.subTest(broken=broken):
                findings, summary = collect(
                    "network", self.LIST, [BAD_IP], broken)
                self.assertEqual(len(findings), 1)
                self.assertEqual(summary["status"], "partial")
                self.assertEqual(list(summary["errors"]), [RULES["domain"]])


class FileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "Bad.exe"
        self.path.write_bytes(b"bad program")
        self.list = ["sha256:" + hashlib.sha256(b"bad program").hexdigest()]

    def test_running_program_is_matched_by_hash(self):
        findings, summary = collect("files", self.list, programs=[str(self.path)])
        finding, = findings
        self.assertEqual(finding["ruleId"], RULES["file"])
        self.assertEqual(finding["evidence"]["seenIn"], [str(self.path)])
        self.assertEqual(finding["entities"][0]["id"],
                         "path:" + str(self.path).lower())
        self.assertEqual(len(AlertEngine().process_scan(findings, summary)), 1)

    def test_no_readable_program_is_a_failed_scan(self):
        for programs in ([str(self.path) + ".missing"], []):
            with self.subTest(programs=programs):
                findings, summary = collect(
                    "files", self.list, programs=programs)
                self.assertEqual(findings, [])
                self.assertEqual(summary["status"], "failed")
                self.assertEqual(summary["completedRuleIds"], [])
                self.assertEqual(list(summary["errors"]), [RULES["file"]])
                self.assertEqual(summary["reducedCoverage"], {})

    def test_unreadable_program_is_reported(self):
        findings, summary = collect(
            "files", self.list,
            programs=[str(self.path) + ".missing", str(self.path)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(summary["status"], "partial")
        self.assertIn(RULES["file"], summary["reducedCoverage"])


if __name__ == "__main__":
    unittest.main()
