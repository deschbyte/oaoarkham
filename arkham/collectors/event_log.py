"""Reads new Windows events and flags suspicious logons, processes and scripts.

Read-only. The Security log needs administrator rights. Process launches are
only seen if Windows process auditing or Sysmon is on, and command lines only if
they are being recorded. The first scan starts from now and reads no history.
"""

import hashlib
import re
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .protection_status import CollectorError, run_powershell

SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
LOGS = {SECURITY: (1102, 4624, 4625, 4688), POWERSHELL: (4104,), SYSMON: (1,)}

MAX_EVENTS = 1000  # per read; a scan keeps reading until the log is finished
BURST_COUNT = 10
BURST_SECONDS = 600
MAX_FAILURES = 5000
MAX_ADDRESSES = 20

LOG_CLEARED = "ARK-BEH-010"
LOGON_BURST = "ARK-BEH-011"
LOGON_AFTER_BURST = "ARK-BEH-012"
ENCODED = "ARK-BEH-013"
OFFICE_CHILD = "ARK-BEH-014"
DOWNLOAD = "ARK-BEH-015"
BACKUP_DELETE = "ARK-BEH-016"
DEFENDER_OFF = "ARK-BEH-017"
AMSI_BYPASS = "ARK-BEH-018"
DOWNLOAD_RUN = "ARK-BEH-019"

# rule: (confidence, ATT&CK technique, logs that can feed it)
RULES = {
    LOG_CLEARED: ("high", "T1070.001", (SECURITY,)),
    LOGON_BURST: ("medium", "T1110", (SECURITY,)),
    LOGON_AFTER_BURST: ("high", "T1110", (SECURITY,)),
    ENCODED: ("medium", "T1059.001", (SECURITY, SYSMON)),
    OFFICE_CHILD: ("high", "T1204.002", (SECURITY, SYSMON)),
    DOWNLOAD: ("medium", "T1105", (SECURITY, SYSMON)),
    BACKUP_DELETE: ("high", "T1490", (SECURITY, SYSMON)),
    DEFENDER_OFF: ("high", "T1562.001", (POWERSHELL, SECURITY, SYSMON)),
    AMSI_BYPASS: ("high", "T1562.001", (POWERSHELL,)),
    DOWNLOAD_RUN: ("medium", "T1059.001", (POWERSHELL,)),
}

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                "cscript.exe", "mshta.exe"}


def _re(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


ENCODED_ARG = _re(r"\s[-/]e(?:c|n[a-z]*)?\s+[\"']?[a-z0-9+/=]{20,}")
DOWNLOAD_ARG = {
    "certutil.exe": _re(r"[-/]urlcache\b.*https?://"),
    "mshta.exe": _re(r"https?://"),
    "regsvr32.exe": _re(r"[-/]i:[\"']?https?://"),
    "bitsadmin.exe": _re(r"[-/]transfer\b.*https?://"),
}
BACKUP_ARG = {
    "vssadmin.exe": _re(r"\bdelete\s+shadows\b"),
    "wmic.exe": _re(r"\bshadowcopy\b.*\bdelete\b"),
    "wbadmin.exe": _re(r"\bdelete\s+(?:catalog|systemstatebackup)\b"),
}
DEFENDER_ARG = _re(
    r"\bSet-MpPreference\b[^|;\r\n]{0,300}-Disable"
    r"(?:Realtime|Behavior|IOAV|Script)\w*[\s:]+(?:\$true|1)\b")
_FETCH = (r"(?:DownloadString|DownloadData|Invoke-WebRequest|"
          r"Invoke-RestMethod|\biwr\b|\birm\b)")
_RUN = r"(?:Invoke-Expression|\biex\b)"
SCRIPT_RULES = (
    (DEFENDER_OFF, DEFENDER_ARG),
    (AMSI_BYPASS, _re(r"amsiInitFailed|AmsiScanBuffer")),
    (DOWNLOAD_RUN, _re(f"{_RUN}.{{0,200}}{_FETCH}|{_FETCH}.{{0,200}}{_RUN}")),
)
SECRET = _re(r"((?:password|passwd|pwd|token|secret|api-?key)[\"']?"
             r"(?:\s*[=:]\s*|\s+))(?:\"[^\"]*\"|'[^']*'|\S+)")

_READER = "System.Diagnostics.Eventing.Reader."


def read_command(log: str, after: Optional[int]) -> str:
    """Build the read for one log. Without `after` it only finds the newest ID."""
    def query(xpath: str) -> str:
        return (f"New-Object {_READER}EventLogQuery('{log}',"
                f"[{_READER}PathType]::LogName,{xpath});")

    ids = " or ".join(f"EventID={i}" for i in LOGS[log])
    command = (
        f"$q={query(repr('*'))}$q.ReverseDirection=$true;"
        f"$r=New-Object {_READER}EventLogReader($q);$e=$r.ReadEvent();"
        "$newest=[long]0;if($e){$newest=[long]$e.RecordId};"
        "$last=[long]0;$x=@();"
    )
    if after is not None:
        # IDs going backwards means the log was recreated, so start over.
        command += (
            f"$after=[long]{int(after)};if($newest -lt $after){{$after=0}};"
            f"$p='*[System[({ids}) and EventRecordID>'+$after+']]';"
            f"$q={query('$p')}$r=New-Object {_READER}EventLogReader($q);"
            f"while($x.Count -lt {MAX_EVENTS}){{$e=$r.ReadEvent();"
            "if(-not $e){break};$last=[long]$e.RecordId;$x+=$e.ToXml()};"
        )
    return command + ("ConvertTo-Json -Compress -InputObject "
                      "@{Newest=$newest;Last=$last;Events=@($x)}")


def parse_event(text: str) -> Dict[str, Any]:
    """Turn event XML into a flat dict. Raises ValueError if it is unusable."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("invalid event XML") from exc
    event: Dict[str, Any] = {"data": {}}
    for node in root.iter():
        tag = node.tag.rpartition("}")[2]
        if tag == "EventID":
            event.setdefault("id", int(node.text or ""))
        elif tag == "EventRecordID":
            event.setdefault("record", int(node.text or ""))
        elif tag == "TimeCreated":
            event.setdefault("time", datetime.strptime(
                node.get("SystemTime", "")[:19], "%Y-%m-%dT%H:%M:%S"
            ).replace(tzinfo=timezone.utc))
        elif tag == "Security":
            event.setdefault("sid", node.get("UserID", ""))
        elif tag == "Data" and node.get("Name"):
            event["data"][node.get("Name")] = node.text or ""
        elif tag in ("SubjectUserName", "SubjectDomainName",
                     "SubjectUserSid"):  # log-cleared events use these tags
            event["data"][tag] = node.text or ""
    if not {"id", "record", "time"} <= event.keys():
        raise ValueError("incomplete event")
    return event


def _account(data: Dict[str, str], prefix: str) -> str:
    name = data.get(prefix + "UserName", "").strip().lower()
    domain = data.get(prefix + "DomainName", "").strip().lower()
    if name in ("", "-"):
        return ""
    return f"{domain}\\{name}" if domain not in ("", "-") else name


def _users(*names: str) -> List[Dict[str, str]]:
    """Entities for real users. Shared system accounts would link everything."""
    result = []
    for name in names:
        name = name.strip().lower()
        if (name in ("", "-", "s-1-0-0", "s-1-5-18", "s-1-5-19", "s-1-5-20")
                or name.endswith("$") or name.startswith("nt authority\\")):
            continue
        entity = {"id": f"user:{name}", "role": "actor"}
        if entity not in result:
            result.append(entity)
    return result


def _hash(text: str) -> str:
    text = " ".join(text.lower().split())
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]


def _excerpt(text: str, start: int = 0) -> str:
    """Short evidence text with obvious secrets masked."""
    return SECRET.sub(r"\1***", text)[max(0, start - 100):][:500]


def _base(path: str) -> str:
    return path.replace("/", "\\").rpartition("\\")[2].lower()


# (rule ID, resource ID, entities, evidence)
Hit = Tuple[str, str, List[Dict[str, str]], Dict[str, Any]]


def check_process(event: Dict[str, Any]) -> List[Hit]:
    data = event["data"]
    if event["id"] == 4688:
        path, parent = data.get("NewProcessName", ""), data.get("ParentProcessName", "")
        users = _users(_account(data, "Subject"), data.get("SubjectUserSid", ""))
    else:
        path, parent = data.get("Image", ""), data.get("ParentImage", "")
        users = _users(data.get("User", ""))
    command = data.get("CommandLine", "")
    image = _base(path)

    rules = []
    if image in ("powershell.exe", "pwsh.exe") and ENCODED_ARG.search(command):
        rules.append(ENCODED)
    if _base(parent) in OFFICE and image in SCRIPT_HOSTS:
        rules.append(OFFICE_CHILD)
    if image in DOWNLOAD_ARG and DOWNLOAD_ARG[image].search(command):
        rules.append(DOWNLOAD)
    if image in BACKUP_ARG and BACKUP_ARG[image].search(command):
        rules.append(BACKUP_DELETE)
    if DEFENDER_ARG.search(command):
        rules.append(DEFENDER_OFF)
    evidence = {"process": path, "parent": parent,
                "commandLine": _excerpt(command)}
    resource = "command:" + _hash(path + " " + command)
    return [(rule, resource, users, evidence) for rule in rules]


def check_script(event: Dict[str, Any]) -> List[Hit]:
    text = event["data"].get("ScriptBlockText", "")
    hits = []
    for rule, pattern in SCRIPT_RULES:
        match = pattern.search(text)
        if match:
            hits.append((rule, "script:" + _hash(text),
                         _users(event.get("sid", "")),
                         {"scriptPath": event["data"].get("Path", ""),
                          "excerpt": _excerpt(text, match.start())}))
    return hits


class Logons:
    """Failed logons and bursts, carried between scans as plain JSON data.

    A burst starts when one account has BURST_COUNT failures in BURST_SECONDS.
    It lasts until that account goes BURST_SECONDS without a failure.
    """

    def __init__(self, state: Dict[str, Any]) -> None:
        # Rows are [time, source, user name, account].
        self.by_source: Dict[str, Deque[List[Any]]] = {}
        self.by_account: Dict[str, Deque[List[Any]]] = {}
        self.bursts: Dict[str, Dict[str, Any]] = {
            account: {**burst, "addresses": list(burst["addresses"])}
            for account, burst in state.get("bursts", {}).items()}
        self.updated: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for row in state.get("failures", []):
            self._remember(list(row))

    def _remember(self, row: List[Any]) -> None:
        self.by_source.setdefault(
            row[1], deque(maxlen=MAX_FAILURES)).append(row)
        self.by_account.setdefault(
            row[3], deque(maxlen=BURST_COUNT)).append(row)

    def failed(self, row: List[Any], logon_type: str) -> None:
        when, account = row[0], row[3]
        self._remember(row)
        burst = self.bursts.get(account)
        if burst and abs(when - burst["last"]) <= BURST_SECONDS:
            added = [row]
        else:
            added = list(self.by_account[account])
            if (len(added) < BURST_COUNT
                    or not 0 <= when - added[0][0] <= BURST_SECONDS):
                return
            burst = {"first": added[0][0], "last": when, "count": 0,
                     "addresses": []}
            self.bursts[account] = burst
        burst["count"] += len(added)
        burst["last"] = max(burst["last"], when)
        burst["logonType"] = logon_type
        for _, source, _, _ in added:
            kind, _, address = source.partition(":")
            if (kind == "ip" and address not in burst["addresses"]
                    and len(burst["addresses"]) < MAX_ADDRESSES):
                burst["addresses"].append(address)
        # The same ID in every scan, so later failures update the same alert.
        burst_id = f"logon:{account}@{_seconds(burst['first'])}"
        self.updated[burst_id] = (account, burst)

    def recent(self, source: str, when: int) -> List[List[Any]]:
        rows = self.by_source.get(source)
        if not rows:
            return []
        while rows and when - rows[0][0] > BURST_SECONDS:
            rows.popleft()
        return [row for row in rows if 0 <= when - row[0] <= BURST_SECONDS]

    def state(self) -> Dict[str, Any]:
        """Only what can still affect a later scan."""
        rows = sorted((row for group in self.by_source.values()
                       for row in group), key=lambda row: row[0])
        newest = max([row[0] for row in rows[-1:]]
                     + [b["last"] for b in self.bursts.values()], default=0)
        return {
            "failures": [row for row in rows if newest - row[0]
                         <= BURST_SECONDS][-MAX_FAILURES:],
            "bursts": {account: burst for account, burst in self.bursts.items()
                       if newest - burst["last"] <= BURST_SECONDS},
        }


def check_logon(event: Dict[str, Any], logons: Logons) -> List[Hit]:
    """Record failures, and flag a sign-in that follows many of them.

    Bursts themselves are reported once each, at the end of the scan.
    """
    data = event["data"]
    user = _account(data, "Target")
    name = data.get("TargetUserName", "").strip().lower()
    address = data.get("IpAddress", "").strip().lower()
    if address in ("", "-", "::1", "127.0.0.1"):
        address = ""
    source = f"ip:{address}" if address else f"user:{name or 'unknown'}"
    when = int(event["time"].timestamp())
    logon_type = data.get("LogonType", "")
    if event["id"] == 4625:
        logons.failed([when, source, name, user or "unknown"], logon_type)
        return []
    recent = logons.recent(source, when)
    names = {row[2] for row in recent}
    if len(recent) < BURST_COUNT or name not in names:
        return []
    entities = _users(user)
    if address:
        entities.append({"id": source, "role": "source"})
    return [(LOGON_AFTER_BURST, f"logon:{source}", entities, {
        "failedLogons": len(recent), "windowSeconds": BURST_SECONDS,
        "accounts": sorted(names)[:20],
        "sourceAddress": address, "logonType": logon_type})]


def check_event(event: Dict[str, Any], logons: Logons) -> List[Hit]:
    if event["id"] == 1102:
        who = _account(event["data"], "Subject")
        return [(LOG_CLEARED, "log:security",
                 _users(who, event["data"].get("SubjectUserSid", "")),
                 {"clearedBy": who})]
    if event["id"] in (4624, 4625):
        return check_logon(event, logons)
    if event["id"] == 4104:
        return check_script(event)
    return check_process(event)


def _read(log: str, after: Optional[int], run: Callable[[str], Any]):
    """Return (events, next cursor, more waiting, unreadable count)."""
    data = run(read_command(log, after))
    if not isinstance(data, dict):
        raise CollectorError("unexpected event log output")
    newest, last, rows = (data.get(k) for k in ("Newest", "Last", "Events"))
    if type(newest) is not int or type(last) is not int or not isinstance(rows, list):
        raise CollectorError("unexpected event log output")
    events, unreadable = [], 0
    for row in rows:
        try:
            events.append(parse_event(row))
        except (TypeError, ValueError):
            unreadable += 1
    more = len(rows) >= MAX_EVENTS
    return events, last if more else max(newest, last), more, unreadable


def collect(
    device_id: str,
    state: Optional[Dict[str, Any]] = None,
    run: Callable[[str], Any] = run_powershell,
    now: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    """Return (findings, scan summary, next state).

    Each log is read to the end. moreWaiting names a log only if a read failed
    partway; its cursor is kept, so the next scan carries on from there.

    reducedCoverage lists rules that ran without one of their logs. Any such
    rule makes the status "partial", because no findings is not an all-clear.

    Save the next state only after the findings are stored. After a crash the
    same events are then read again, and their stable IDs prevent duplicates.
    """
    state = state or {}
    cursors = dict(state.get("cursors", {}))
    logons = Logons(state)
    scan_id = str(uuid.uuid4())
    # (rule, resource ID, source event ID, event ID, time, entities, evidence)
    hits: List[Tuple[Any, ...]] = []
    logs: Dict[str, str] = {}
    more_waiting: List[str] = []
    unreadable = 0

    for log in LOGS:
        logs[log] = "ok"
        more = True
        started = False
        while more:
            before = cursors.get(log)
            try:
                events, cursor, more, bad = _read(log, before, run)
                if more and cursor == before:
                    started = True
                    raise CollectorError("event log read made no progress")
            except CollectorError as exc:
                logs[log] = str(exc) or "could not read log"
                if started:
                    more_waiting.append(log)
                break
            started = True
            cursors[log] = cursor
            unreadable += bad
            for event in events:
                event_id = (f"{log}:{event['record']}:"
                            f"{_timestamp(event['time'])}")
                for rule, resource, entities, evidence in check_event(
                        event, logons):
                    hits.append((rule, resource, event_id, event["id"],
                                 event["time"], entities, evidence))

    for burst_id, (account, burst) in logons.updated.items():
        entities = _users(account) + [{"id": f"ip:{address}", "role": "source"}
                                      for address in burst["addresses"]]
        # The alert layer skips source event IDs it has seen, so this one
        # includes the count to let a growing burst through as an update.
        hits.append((LOGON_BURST, burst_id, f"{burst_id}:{burst['count']}",
                     4625, datetime.fromtimestamp(burst["last"], timezone.utc),
                     entities, {
                         "account": account,
                         "failedLogons": burst["count"],
                         "firstSeen": _seconds(burst["first"]),
                         "lastSeen": _seconds(burst["last"]),
                         "sourceAddresses": list(burst["addresses"]),
                         "logonType": burst["logonType"]}))

    completed_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    findings = []
    for rule, resource, source_id, event_id, when, entities, evidence in sorted(
            hits, key=lambda hit: hit[4]):
        confidence, technique, _ = RULES[rule]
        findings.append({
            "scanId": scan_id,
            "deviceId": device_id,
            "source": "windows-event-log",
            "sourceEventId": source_id,
            # The clock may have been set back since the event.
            "observedAt": _timestamp(min(when, completed_at)),
            "surface": "endpoint",
            "category": "behavior",
            "detectionMethod": "behavioral",
            "ruleId": rule,
            "resourceId": resource,
            "entities": entities,
            "confidence": confidence,
            "evidence": {**evidence, "eventId": event_id,
                         "eventTime": _timestamp(when),
                         "attackTechnique": technique},
        })

    completed, errors, reduced = [], {}, {}
    for rule, (_, _, sources) in RULES.items():
        missing = [log for log in sources if logs[log] != "ok"]
        reason = "; ".join(f"{log}: {logs[log]}" for log in missing)
        if len(missing) == len(sources):
            errors[rule] = reason
            continue
        completed.append(rule)
        if missing:
            reduced[rule] = f"Reduced coverage, ran without {reason}"

    summary = {
        "scanId": scan_id,
        "deviceId": device_id,
        "completedAt": _timestamp(completed_at),
        "status": ("failed" if not completed else
                   "partial" if errors or reduced else "success"),
        "completedRuleIds": completed,
        "errors": errors,
        "reducedCoverage": reduced,
        "logs": logs,
        "moreWaiting": more_waiting,
        "unreadableEvents": unreadable,
    }
    return findings, summary, {"cursors": cursors, **logons.state()}


def _timestamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _seconds(value: int) -> str:
    return _timestamp(datetime.fromtimestamp(value, timezone.utc))
