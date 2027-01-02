"""Runs the collectors, saves their state and shows the alerts.

    python -m arkham scan [--history]   check once
    python -m arkham watch [--history]  keep checking until Ctrl+C
    python -m arkham alerts             list alerts that are not resolved
    python -m arkham ack ID             keep an alert, but stop repeating it
    python -m arkham accept ID CODE     mark a service/task/startup/admin change
                                        as normal and resolve its alert
    python -m arkham resolve ID         close an alert

    python -m arkham import FILE        load a downloaded threat list
    python -m arkham test-popup         show an example pop-up

To match known-bad files, addresses and domains, put a list you trust in
indicators.txt in the data folder. See ioc.py for the format, and feeds.py for
the lists that import can read.

Arkham only reads from Windows. It writes to its own data folder, which holds
evidence such as account names and command lines in plain text.
"""

import argparse
import hashlib
import json
import os
import platform
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

from . import baseline
from .alert_store import StoredAlertEngine
from .collectors import event_log, indicators, persistence, protection_status
from .collectors.protection_status import CollectorError, run_powershell
from .feeds import import_list, load_lists
from .notify import message, show

try:
    import msvcrt
except ImportError:  # not Windows
    msvcrt = None
    import fcntl

STATE_RULES = (protection_status.RULE_REALTIME,
               protection_status.RULE_DEFINITIONS,
               protection_status.RULE_FIREWALL)
QUICK_PARTS = ("events", "network")  # checked every minute by watch
PARTS = ("protection", "persistence", "files") + QUICK_PARTS
EVENT_SECONDS = 60
FULL_SECONDS = 900
LOCK_WAIT_SECONDS = 60
MAX_LOG_BYTES = 1_000_000

TITLES = {
    "ARK-HLT-001": "Defender real-time protection is off",
    "ARK-HLT-002": "Defender definitions are out of date",
    "ARK-CFG-001": "A Windows Firewall profile is off",
    "ARK-BEH-001": "New or changed service",
    "ARK-BEH-002": "New or changed scheduled task",
    "ARK-BEH-003": "New or changed startup item",
    "ARK-BEH-004": "New or changed local administrator",
    "ARK-BEH-010": "The Security log was cleared",
    "ARK-BEH-011": "Many failed sign-ins to one account",
    "ARK-BEH-012": "Successful sign-in after many failures",
    "ARK-BEH-013": "PowerShell ran an encoded command",
    "ARK-BEH-014": "An Office app started a script program",
    "ARK-BEH-015": "A Windows tool was used to download a file",
    "ARK-BEH-016": "Backups or restore points were being deleted",
    "ARK-BEH-017": "A command tried to turn off Defender",
    "ARK-BEH-018": "A script may be bypassing malware scanning",
    "ARK-BEH-019": "A script downloaded and ran code",
    "ARK-BEH-020": "One source tried many accounts",
    "ARK-MAL-001": "Defender found malware",
    "ARK-MAL-002": "Defender could not clean up malware",
    "ARK-PUA-001": "Defender found a potentially unwanted app",
    "ARK-IOC-001": "A running program is on your known-bad list",
    "ARK-IOC-002": "Connection to an address on your known-bad list",
    "ARK-IOC-003": "A domain on your known-bad list was looked up",
}
HIDDEN_EVIDENCE = {"eventId", "eventTime", "baselineKind", "changedFields"}


class ArkhamError(Exception):
    """A problem to show the user as a plain message."""


class Busy(ArkhamError):
    """Another Arkham command is using the data folder."""


def default_folder() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "Arkham"


@contextmanager
def locked(folder: Path) -> Iterator[None]:
    """Allow one command at a time. Windows drops the lock if we crash."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(folder / "arkham.lock", "a+b") as handle:
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                handle.seek(0)
                if msvcrt:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise Busy("another Arkham command is running, "
                               "try again in a minute") from exc
                time.sleep(0.5)
        try:
            yield
        finally:
            handle.seek(0)
            if msvcrt:
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def open_engine(folder: Path) -> StoredAlertEngine:
    path = folder / "alerts.json"
    try:
        return StoredAlertEngine(path, state_rules=STATE_RULES)
    except ValueError as exc:
        raise ArkhamError(f"cannot use saved alerts in {path}: {exc}") from exc


def load_events(folder: Path) -> Dict[str, Any]:
    """Where each event log was read up to. A damaged file is an error, because
    starting over would silently skip events."""
    path = folder / "events.json"
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except ValueError as exc:
        raise ArkhamError(f"cannot use saved state in {path}: {exc}") from exc
    if not isinstance(state, dict) or not isinstance(state.get("cursors"), dict):
        raise ArkhamError(f"cannot use saved state in {path}: wrong format")
    return state


def save_events(folder: Path, state: Dict[str, Any]) -> None:
    fd, temp_path = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, folder / "events.json")
    except BaseException:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def _coverage(summary: Dict[str, Any]) -> Dict[str, List[str]]:
    """Map each reason a check was missing or limited to its rules."""
    reasons: Dict[str, List[str]] = {}
    for rule, reason in summary["errors"].items():
        reasons.setdefault(f"Not checked ({reason})", []).append(rule)
    for rule, reason in summary.get("reducedCoverage", {}).items():
        reasons.setdefault(reason, []).append(rule)
    if summary.get("unreadableEvents"):
        reasons[f"{summary['unreadableEvents']} events could not be read"] = []
    return reasons


def scan(
    folder: Path,
    device_id: str,
    parts: Sequence[str] = PARTS,
    history: bool = False,
    run: Callable[[str], Any] = run_powershell,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Run the chosen collectors once.

    Alerts are saved before each collector's own state. After a crash the same
    data is read again, and the alert engine ignores what it already has.

    `history` reads event logs that have no saved position from the start.
    """
    with locked(folder):
        # Load everything first, so damaged state stops the scan early.
        engine = open_engine(folder)
        known = baseline.load(str(folder / "baseline.json"))
        events = load_events(folder)
        notify: List[str] = []
        learned: List[str] = []
        coverage: Dict[str, Dict[str, List[str]]] = {}

        # A missing or broken list must not stop the other checks.
        index, warnings = load_lists(folder)
        coverage["indicators"] = {warning: [] for warning in warnings}

        if "protection" in parts:
            findings, summary = protection_status.collect(
                device_id, run=run, now=now)
            notify += engine.process_scan(findings, summary)
            coverage["protection"] = _coverage(summary)

        if "persistence" in parts:
            findings, summary, updated, _ = persistence.collect(
                device_id, known, run=run, now=now)
            notify += engine.process_scan(findings, summary)
            if updated != (known or {}):
                baseline.save(str(folder / "baseline.json"), updated)
            learned = summary["learnedRuleIds"]
            coverage["persistence"] = _coverage(summary)

        if "events" in parts:
            if history:
                events = {**events, "cursors": {
                    **{log: 0 for log in event_log.LOGS},
                    **events.get("cursors", {})}}
            findings, summary, events = event_log.collect(
                device_id, events, run=run, now=now, index=index)
            notify += engine.process_scan(findings, summary)
            save_events(folder, events)
            coverage["events"] = _coverage(summary)
            if summary["logs"][event_log.SECURITY] != "ok":
                coverage["events"]["The Security log usually needs PowerShell "
                                   "to be run as administrator"] = []

        for part in ("network", "files"):
            if part in parts and index is not None:
                findings, summary = indicators.collect(
                    device_id, index, part, run=run, now=now)
                notify += engine.process_scan(findings, summary)
                coverage[part] = _coverage(summary)

        return {
            "alerts": [engine.alerts[aid] for aid in dict.fromkeys(notify)],
            "open": sum(a["status"] == "open" for a in engine.alerts.values()),
            "learned": learned,
            "coverage": coverage,
        }


def _find(engine: StoredAlertEngine, prefix: str) -> Dict[str, Any]:
    prefix = prefix.strip().lower()
    matches = [a for aid, a in engine.alerts.items()
               if prefix and aid.startswith(prefix) and a["status"] != "resolved"]
    if not matches:
        raise ArkhamError(f"no unresolved alert starts with {prefix!r}")
    if len(matches) > 1:
        raise ArkhamError(f"{prefix!r} matches {len(matches)} alerts, "
                          "type more of the ID")
    return matches[0]


def review_code(alert: Dict[str, Any]) -> str:
    """Identify the exact value an alert shows. Later scans can replace it."""
    evidence = alert["evidence"]
    value = json.dumps([evidence["baselineKind"], alert["resourceId"],
                        evidence["after"]], sort_keys=True)
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def change_alert(folder: Path, action: str, prefix: str,
                 code: str = "") -> str:
    """Apply ack, accept or resolve, and return a message."""
    with locked(folder):
        engine = open_engine(folder)
        alert = _find(engine, prefix)
        aid = alert["alertId"]
        persistent = alert["source"] == "arkham-persistence"
        if action == "ack":
            engine.acknowledge(aid)
            return f"Acknowledged {aid[:8]}."
        if action == "accept":
            if not persistent:
                raise ArkhamError("only service, task, startup and "
                                  "administrator changes can be accepted")
            if code.strip().lower() != review_code(alert):
                raise ArkhamError(
                    "that code does not match. The item may have changed since "
                    "you reviewed it. Run alerts and check it again")
            # Accept what the alert showed, not whatever is there now, so a
            # later change to the same item is still reported.
            kind = alert["evidence"]["baselineKind"]
            rid = alert["resourceId"]
            path = str(folder / "baseline.json")
            known = baseline.load(path)
            if known is None or kind not in known:
                raise ArkhamError("the saved baseline for this alert is missing")
            baseline.save(path, baseline.accept(
                known, {kind: {rid: alert["evidence"]["after"]}}, kind, rid))
            engine.resolve(aid)
            return f"Marked as normal and resolved {aid[:8]}."
        engine.resolve(aid)
        note = (" It will come back if the change is still there. Use accept "
                "to mark it as normal.") if persistent else ""
        return f"Resolved {aid[:8]}.{note}"


def _clean(value: Any, limit: Optional[int] = 300) -> str:
    """One safe line. Names and commands come from the machine being checked,
    so control characters could otherwise rewrite what the terminal shows.
    They are printed as escape codes, so nothing is hidden."""
    if isinstance(value, dict):
        value = ", ".join(f"{k}: {v}" for k, v in value.items())
    elif isinstance(value, list):
        value = ", ".join(str(item) for item in value)
    text = "".join(c if c.isprintable() else
                   c.encode("unicode_escape").decode("ascii")
                   for c in str(value))
    if limit is None or len(text) <= limit:
        return text
    return text[:limit] + "..."


def describe(alert: Dict[str, Any]) -> str:
    rule = alert["ruleId"]
    # A change that can be accepted must be shown in full, never cut off.
    acceptable = alert["source"] == "arkham-persistence"
    limit = None if acceptable else 300
    lines = [
        f"[{alert['severity'].upper()}] {TITLES.get(rule, rule)}",
        f"  ID: {alert['alertId'][:8]}  Rule: {rule}  Status: {alert['status']}",
        f"  Item: {_clean(alert['resourceId'], limit)}",
        f"  Seen: {alert['firstSeen']} to {alert['lastSeen']}",
    ]
    if alert.get("incidentId"):
        lines.append(f"  Linked incident: {alert['incidentId'][:8]}")
    for name, value in alert["evidence"].items():
        if name not in HIDDEN_EVIDENCE and value not in (None, "", [], {}):
            lines.append(f"  {_clean(name)}: {_clean(value, limit)}")
    if acceptable:
        lines.append(f"  If this is expected: accept {alert['alertId'][:8]} "
                     f"{review_code(alert)}")
    return "\n".join(lines)


def _print_alerts(alerts: List[Dict[str, Any]]) -> None:
    for alert in sorted(alerts, key=lambda a: -a["riskScore"]):
        print(describe(alert) + "\n")


def _print_coverage(reasons: Dict[str, List[str]]) -> None:
    for reason, rules in reasons.items():
        names = f": {', '.join(rules)}" if rules else ""
        print(f"Coverage warning: {_clean(reason)}{names}")


def _print_learned(rules: List[str]) -> None:
    if rules:
        print(f"Saved the current state as normal for {', '.join(rules)}. "
              "Anything already on this PC was not judged.")


def watch(folder: Path, device_id: str, history: bool,
          run: Callable[[str], Any],
          sleep: Callable[[float], None] = time.sleep) -> None:
    """Check events and connections every minute, the rest every 15 minutes."""
    print("Watching. Press Ctrl+C to stop.", flush=True)
    next_full = time.monotonic()
    shown: Dict[str, Dict[str, List[str]]] = {}
    while True:
        full = time.monotonic() >= next_full
        try:
            # State is reloaded each time, so ack works from another window.
            result = scan(folder, device_id, PARTS if full else QUICK_PARTS,
                          history, run)
        except (Busy, OSError) as exc:
            print(f"This check failed and will be retried: {_clean(exc)}")
        else:
            if full:
                next_full = time.monotonic() + FULL_SECONDS
            _print_learned(result["learned"])
            _print_alerts(result["alerts"])
            if result["alerts"]:
                try:
                    show(*message(result["alerts"], TITLES), run)
                except CollectorError as exc:
                    print(f"Could not show a pop-up: {_clean(exc)}")
            for part, reasons in result["coverage"].items():
                if reasons != shown.get(part, {}):
                    _print_coverage(reasons)
                    if not reasons:
                        print(f"Full coverage is back for: {part}")
                shown[part] = reasons
        sys.stdout.flush()
        sleep(EVENT_SECONDS)


def open_log(folder: Path) -> Any:
    """Where watch writes when it runs without a window."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / "watch.log"
    if path.exists() and path.stat().st_size > MAX_LOG_BYTES:
        os.replace(path, folder / "watch.old.log")
    return open(path, "a", encoding="utf-8", errors="replace", buffering=1)


def main(argv: Optional[Sequence[str]] = None,
         run: Callable[[str], Any] = run_powershell) -> int:
    parser = argparse.ArgumentParser(
        prog="arkham", description="Read-only security checks for this PC.")
    parser.add_argument("--data-dir", type=Path, default=default_folder(),
                        help="where Arkham keeps its state")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("scan", "check once"), ("watch", "keep checking")):
        command = commands.add_parser(name, help=text)
        command.add_argument(
            "--history", action="store_true",
            help="on the first run, read existing event logs too")
    command = commands.add_parser("import", help="load a downloaded threat list")
    command.add_argument("file", type=Path, help="the downloaded list")
    commands.add_parser("test-popup", help="show an example pop-up")
    commands.add_parser("alerts", help="list unresolved alerts")
    for name, text in (("ack", "acknowledge an alert"),
                       ("accept", "mark a change as normal"),
                       ("resolve", "close an alert")):
        command = commands.add_parser(name, help=text)
        command.add_argument("id", help="start of the alert ID")
        if name == "accept":
            command.add_argument("code", help="code shown with the alert")
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    device_id = platform.node().strip().lower() or "this-pc"
    try:
        if args.command == "scan":
            result = scan(args.data_dir, device_id, history=args.history, run=run)
            _print_learned(result["learned"])
            _print_alerts(result["alerts"])
            for reasons in result["coverage"].values():
                _print_coverage(reasons)
            print(f"{len(result['alerts'])} new or reopened alerts, "
                  f"{result['open']} open in total.")
        elif args.command == "import":
            with locked(args.data_dir):
                count, skipped = import_list(args.data_dir, args.file)
            print(f"Imported {count} known-bad entries, skipped {skipped}.")
        elif args.command == "test-popup":
            try:
                show("Arkham: test", "Pop-ups are working.", run)
            except CollectorError as exc:
                raise ArkhamError(f"could not show a pop-up: {exc}") from exc
            print("Sent a test pop-up. If you did not see one, check Windows "
                  "notification settings and Do not disturb.")
        elif args.command == "watch":
            if sys.stdout is None:  # started by pythonw, so there is no window
                sys.stdout = sys.stderr = open_log(args.data_dir)
                print(f"Started {datetime.now():%Y-%m-%d %H:%M:%S}")
            watch(args.data_dir, device_id, args.history, run)
        elif args.command == "alerts":
            with locked(args.data_dir):
                engine = open_engine(args.data_dir)
            alerts = [a for a in engine.alerts.values()
                      if a["status"] != "resolved"]
            _print_alerts(alerts)
            print(f"{len(alerts)} unresolved alerts.")
        else:
            print(change_alert(args.data_dir, args.command, args.id,
                               getattr(args, "code", "")))
    except KeyboardInterrupt:
        print("Stopped.")
    except (ArkhamError, baseline.BaselineError, OSError, ValueError) as exc:
        print(f"Arkham stopped: {_clean(exc)}", file=sys.stderr)
        if args.command == "watch":
            try:
                show("Arkham stopped checking this PC",
                     "Run a scan to see the problem.", run)
            except CollectorError:
                pass  # the message above is already printed or logged
        return 1
    return 0
