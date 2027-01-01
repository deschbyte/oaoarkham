"""Reads new Windows events and flags suspicious logons, processes and scripts.

Read-only. The Security log needs administrator rights. Process launches are
only seen if Windows process auditing or Sysmon is on, and command lines only if
they are being recorded. The first scan starts from now and reads no history.
"""

import hashlib
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .protection_status import CollectorError, run_powershell

SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
LOGS = {SECURITY: (1102, 4624, 4625, 4688), POWERSHELL: (4104,), SYSMON: (1,)}

MAX_EVENTS = 1000  # per log and scan; the rest is read by the next scan
BURST_COUNT = 10
BURST_SECONDS = 600
MAX_FAILURES = 5000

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


def check_logon(event: Dict[str, Any], failures: List[List[Any]]) -> List[Hit]:
    """Track failed logons in `failures` as [time, source, user] rows."""
    data = event["data"]
    user = _account(data, "Target")
    name = data.get("TargetUserName", "").strip().lower()
    address = data.get("IpAddress", "").strip().lower()
    if address in ("", "-", "::1", "127.0.0.1"):
        address = ""
    source = f"ip:{address}" if address else f"user:{name or 'unknown'}"
    when = event["time"].timestamp()
    if event["id"] == 4625:
        failures.append([when, source, name])
    recent = [f for f in failures
              if f[1] == source and 0 <= when - f[0] <= BURST_SECONDS]
    if len(recent) < BURST_COUNT:
        return []
    if event["id"] == 4624 and name not in {f[2] for f in recent}:
        return []
    entities = _users(user)
    if address:
        entities.append({"id": source, "role": "source"})
    rule = LOGON_BURST if event["id"] == 4625 else LOGON_AFTER_BURST
    return [(rule, f"logon:{source}", entities, {
        "failedLogons": len(recent), "windowSeconds": BURST_SECONDS,
        "accounts": sorted({f[2] for f in recent})[:20],
        "sourceAddress": address, "logonType": data.get("LogonType", "")})]


def check_event(event: Dict[str, Any], failures: List[List[Any]]) -> List[Hit]:
    if event["id"] == 1102:
        who = _account(event["data"], "Subject")
        return [(LOG_CLEARED, "log:security",
                 _users(who, event["data"].get("SubjectUserSid", "")),
                 {"clearedBy": who})]
    if event["id"] in (4624, 4625):
        return check_logon(event, failures)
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

    Save the next state only after the findings are stored. After a crash the
    same events are then read again, and their stable IDs prevent duplicates.
    """
    state = state or {}
    cursors = dict(state.get("cursors", {}))
    failures = [list(row) for row in state.get("failures", [])]
    scan_id = str(uuid.uuid4())
    pending = []
    logs: Dict[str, str] = {}
    more_waiting: List[str] = []
    unreadable = 0

    for log in LOGS:
        try:
            events, cursor, more, bad = _read(log, cursors.get(log), run)
        except CollectorError as exc:
            logs[log] = str(exc) or "could not read log"
            continue
        logs[log] = "ok"
        cursors[log] = cursor
        unreadable += bad
        if more:
            more_waiting.append(log)
        pending.extend((log, event) for event in events)

    completed_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    findings = []
    for log, event in pending:
        for rule, resource, entities, evidence in check_event(event, failures):
            confidence, technique, _ = RULES[rule]
            event_time = _timestamp(event["time"])
            findings.append({
                "scanId": scan_id,
                "deviceId": device_id,
                "source": "windows-event-log",
                "sourceEventId": f"{log}:{event['record']}:{event_time}",
                # The clock may have been set back since the event.
                "observedAt": _timestamp(min(event["time"], completed_at)),
                "surface": "endpoint",
                "category": "behavior",
                "detectionMethod": "behavioral",
                "ruleId": rule,
                "resourceId": resource,
                "entities": entities,
                "confidence": confidence,
                "evidence": {**evidence, "eventId": event["id"],
                             "eventTime": event_time,
                             "attackTechnique": technique},
            })

    completed, errors = [], {}
    for rule, (_, _, sources) in RULES.items():
        if any(logs[log] == "ok" for log in sources):
            completed.append(rule)
        else:
            errors[rule] = "; ".join(f"{log}: {logs[log]}" for log in sources)

    if failures:
        newest = max(row[0] for row in failures)
        failures = [row for row in failures
                    if newest - row[0] <= BURST_SECONDS][-MAX_FAILURES:]
    summary = {
        "scanId": scan_id,
        "deviceId": device_id,
        "completedAt": _timestamp(completed_at),
        "status": ("success" if not errors else
                   "partial" if completed else "failed"),
        "completedRuleIds": completed,
        "errors": errors,
        "logs": logs,
        "moreWaiting": more_waiting,
        "unreadableEvents": unreadable,
    }
    return findings, summary, {"cursors": cursors, "failures": failures}


def _timestamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")
