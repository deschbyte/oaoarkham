"""Reads new Windows events: logons, processes, scripts, Defender detections.

Read-only. The Security log needs administrator rights. Process launches are
only seen if Windows process auditing or Sysmon is on, and command lines only if
they are being recorded. The first scan starts from now and reads no history.
"""

import copy
import hashlib
import re
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from ..ioc import RULES as IOC_RULES, IndicatorIndex, canonical
from .protection_status import CollectorError, run_powershell

SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
LOGS = {SECURITY: (1102, 4624, 4625, 4688), POWERSHELL: (4104,),
        SYSMON: (1, 22),
        DEFENDER: (1116, 1117, 1118, 1119)}

MAX_EVENTS = 1000  # per read; a scan keeps reading until the log is finished
BURST_COUNT = 10
BURST_SECONDS = 600
MAX_FAILURES = 5000
MAX_ADDRESSES = 20
MAX_PROGRAMS = 20
SPRAY_ACCOUNTS = 5  # different accounts failing from one place in BURST_SECONDS
MAX_SPRAYED = 1000
NOT_RECORDED = "not recorded"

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
PASSWORD_SPRAY = "ARK-BEH-020"
MALWARE_FOUND = "ARK-MAL-001"
THREAT_NOT_REMOVED = "ARK-MAL-002"
PUA_FOUND = "ARK-PUA-001"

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
    PASSWORD_SPRAY: ("medium", "T1110.003", (SECURITY,)),
    MALWARE_FOUND: ("high", "", (DEFENDER,)),
    THREAT_NOT_REMOVED: ("high", "", (DEFENDER,)),
    PUA_FOUND: ("high", "", (DEFENDER,)),
}

# Shared with the DNS cache check in indicators.py, which reports its coverage.
LISTED_DOMAIN = IOC_RULES["domain"]
LISTED_DOMAIN_RULE = ("medium", "", (SYSMON,))

# Rules fed by Defender's verdicts. The rest are "behavior" or "ioc".
CATEGORIES = {MALWARE_FOUND: "malware", THREAT_NOT_REMOVED: "malware",
              PUA_FOUND: "pua"}
DEFENDER_ACTIONS = {"1": "cleaned", "2": "quarantined", "3": "removed",
                    "6": "allowed", "9": "no action", "10": "blocked"}
PUA_CATEGORY = "27"
MAX_PATHS = 20

# Windows status codes for failed logons.
FAILURE_REASONS = {
    "0xc0000064": "account does not exist",
    "0xc000006a": "wrong password",
    "0xc000006d": "user name or password rejected",
    "0xc000006e": "account restriction",
    "0xc000006f": "outside allowed hours",
    "0xc0000070": "not allowed from this computer",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc000015b": "logon type not allowed",
    "0xc0000193": "account expired",
    "0xc0000224": "password must be changed",
    "0xc0000234": "account locked out",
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


def check_detection(event: Dict[str, Any]) -> List[Hit]:
    """Turn Defender's detection and clean-up events into findings.

    Events about one detection share its ID, so the clean-up result updates the
    first alert. A failed clean-up of malware also gets an alert of its own.
    """
    data = {key: value.strip() for key, value in event["data"].items()}
    name = data.get("Threat Name") or "unknown threat"
    path = data.get("Path", "")
    pua = (data.get("Category ID") == PUA_CATEGORY
           or name.lower().startswith("pua"))
    failed = event["id"] in (1118, 1119)
    if failed:
        outcome = "clean-up failed"
    elif event["id"] == 1116:
        outcome = "found, no result recorded yet"
    else:
        outcome = DEFENDER_ACTIONS.get(data.get("Action ID", ""),
                                       "action taken")

    entities = _users(data.get("Detection User", ""))
    for part in path.split(";")[:MAX_PATHS]:
        kind, _, location = part.strip().partition(":_")
        entity = {"id": f"path:{location.strip().lower()}", "role": "target"}
        if kind == "file" and location.strip() and entity not in entities:
            entities.append(entity)
    detection = data.get("Detection ID") or f"record-{event['record']}"
    evidence = {
        "threatName": name, "outcome": outcome,
        "defenderSeverity": data.get("Severity Name", ""),
        "defenderCategory": data.get("Category Name", ""),
        "path": _excerpt(path), "process": data.get("Process Name", ""),
        "error": data.get("Error Description", "") if failed else ""}
    rules = [PUA_FOUND if pua else MALWARE_FOUND]
    if failed and not pua:
        rules.append(THREAT_NOT_REMOVED)
    return [(rule, f"detection:{detection.lower()}", entities, evidence)
            for rule in rules]


def _failure_reason(data: Dict[str, str]) -> str:
    """SubStatus is the precise reason, but is 0x0 when only Status is set."""
    for field in ("SubStatus", "Status"):
        code = data.get(field, "").strip().lower()
        if code not in ("", "-", "0x0", "0x00000000"):
            return f"{FAILURE_REASONS.get(code, 'other')} ({code})"
    return NOT_RECORDED


def _tally(counts: Dict[str, int], key: str, limit: int) -> None:
    if key in counts or len(counts) < limit:
        counts[key] = counts.get(key, 0) + 1


def _origin(source: str) -> str:
    """Where a failure came from, for counting accounts tried from one place."""
    return source if source.startswith("ip:") else "no-address"


class Logons:
    """Failed logons, bursts and sprays, carried between scans as JSON data.

    A burst starts when one account has BURST_COUNT failures in BURST_SECONDS.
    A spray starts when SPRAY_ACCOUNTS accounts fail from one place in that
    time. Each lasts until BURST_SECONDS pass without another failure.
    """

    def __init__(self, state: Dict[str, Any]) -> None:
        # Rows are [time, source, user name, account, program, reason].
        self.by_source: Dict[str, Deque[List[Any]]] = {}
        self.by_account: Dict[str, Deque[List[Any]]] = {}
        self.by_origin: Dict[str, Deque[List[Any]]] = {}
        # Last failure per user name, so most failures need no row search.
        self.latest: Dict[str, Dict[str, int]] = {}
        self.bursts: Dict[str, Dict[str, Any]] = copy.deepcopy(
            state.get("bursts", {}))
        self.sprays: Dict[str, Dict[str, Any]] = copy.deepcopy(
            state.get("sprays", {}))
        self.updated: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        self.updated_sprays: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        # State saved by an older version has no programs or reasons.
        for burst in self.bursts.values():
            burst.setdefault("programs", {})
            burst.setdefault("reasons", {})
        for row in state.get("failures", []):
            self._remember((list(row) + [NOT_RECORDED] * 2)[:6])

    def _remember(self, row: List[Any]) -> None:
        self.by_source.setdefault(
            row[1], deque(maxlen=MAX_FAILURES)).append(row)
        self.by_account.setdefault(
            row[3], deque(maxlen=BURST_COUNT)).append(row)
        origin = _origin(row[1])
        self.by_origin.setdefault(
            origin, deque(maxlen=MAX_FAILURES)).append(row)
        if row[2] not in ("", "-"):
            self.latest.setdefault(origin, {})[row[2]] = row[0]

    def failed(self, row: List[Any], logon_type: str) -> None:
        self._remember(row)
        self._update_burst(row, logon_type)
        self._update_spray(row)

    def _update_spray(self, row: List[Any]) -> None:
        when, origin = row[0], _origin(row[1])
        spray = self.sprays.get(origin)
        if spray and abs(when - spray["last"]) <= BURST_SECONDS:
            added = [row]
        else:
            latest = self.latest.get(origin, {})
            for name in [n for n, seen in latest.items()
                         if when - seen > BURST_SECONDS]:
                del latest[name]
            if len(latest) < SPRAY_ACCOUNTS:
                return
            added = [r for r in self.by_origin[origin]
                     if 0 <= when - r[0] <= BURST_SECONDS]
            if len({r[2] for r in added} - {"", "-"}) < SPRAY_ACCOUNTS:
                return
            spray = {"first": min(r[0] for r in added), "last": when,
                     "count": 0, "accounts": {}, "programs": {},
                     "reasons": {}}
            self.sprays[origin] = spray
        spray["count"] += len(added)
        spray["last"] = max(spray["last"], when)
        for _, _, name, account, program, reason in added:
            if name not in ("", "-"):
                _tally(spray["accounts"], account, MAX_SPRAYED)
            _tally(spray["programs"], program, MAX_PROGRAMS)
            _tally(spray["reasons"], reason, MAX_PROGRAMS)
        spray_id = f"spray:{origin}@{_seconds(spray['first'])}"
        self.updated_sprays[spray_id] = (origin, spray)

    def spraying(self, source: str, when: int) -> bool:
        """Whether this address is trying, or just tried, many accounts."""
        spray = self.sprays.get(source)
        return bool(spray) and (
            spray["first"] <= when <= spray["last"] + BURST_SECONDS)

    def _update_burst(self, row: List[Any], logon_type: str) -> None:
        when, account = row[0], row[3]
        burst = self.bursts.get(account)
        if burst and abs(when - burst["last"]) <= BURST_SECONDS:
            added = [row]
        else:
            added = list(self.by_account[account])
            if (len(added) < BURST_COUNT
                    or not 0 <= when - added[0][0] <= BURST_SECONDS):
                return
            burst = {"first": added[0][0], "last": when, "count": 0,
                     "addresses": [], "programs": {}, "reasons": {}}
            self.bursts[account] = burst
        burst["count"] += len(added)
        burst["last"] = max(burst["last"], when)
        burst["logonType"] = logon_type
        for _, source, _, _, program, reason in added:
            _tally(burst["programs"], program, MAX_PROGRAMS)
            _tally(burst["reasons"], reason, MAX_PROGRAMS)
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
            "sprays": {origin: spray for origin, spray in self.sprays.items()
                       if newest - spray["last"] <= BURST_SECONDS},
        }


def check_logon(event: Dict[str, Any], logons: Logons) -> List[Hit]:
    """Record failures, and flag a sign-in that follows many of them.

    After a spray, any sign-in from that address counts, because the guess that
    works may be the first one for its account.

    Bursts and sprays are reported once each, at the end of the scan.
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
        program = data.get("ProcessName", "").strip()
        if program in ("", "-"):
            program = NOT_RECORDED
        logons.failed([when, source, name, user or "unknown", program,
                       _failure_reason(data)], logon_type)
        return []
    recent = logons.recent(source, when)
    names = {row[2] for row in recent}
    sprayed = logons.spraying(source, when)
    if not sprayed and (len(recent) < BURST_COUNT or name not in names):
        return []
    entities = _users(user)
    if address:
        entities.append({"id": source, "role": "source"})
    return [(LOGON_AFTER_BURST, f"logon:{source}", entities, {
        "failedLogons": len(recent), "windowSeconds": BURST_SECONDS,
        "accounts": sorted(names)[:20], "passwordSpraying": sprayed,
        "sourceAddress": address, "logonType": logon_type})]


def check_lookup(event: Dict[str, Any],
                 index: Optional[IndicatorIndex]) -> List[Hit]:
    """Match one Sysmon DNS lookup against the known-bad list, if there is one."""
    data = event["data"]
    try:
        domain = canonical("domain:" + data.get("QueryName", ""))
    except ValueError:
        return []  # such as single-word names, which no list can contain
    if index is None or domain not in index.values:
        return []
    return [(LISTED_DOMAIN, domain, _users(data.get("User", "")),
             {"match": "exact", "indicator": domain,
              "seenIn": [data.get("Image") or "unknown program"]})]


def check_event(event: Dict[str, Any], logons: Logons,
                index: Optional[IndicatorIndex] = None) -> List[Hit]:
    if event["id"] == 22:
        return check_lookup(event, index)
    if event["id"] == 1102:
        who = _account(event["data"], "Subject")
        return [(LOG_CLEARED, "log:security",
                 _users(who, event["data"].get("SubjectUserSid", "")),
                 {"clearedBy": who})]
    if event["id"] in (4624, 4625):
        return check_logon(event, logons)
    if event["id"] in LOGS[DEFENDER]:
        return check_detection(event)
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
    index: Optional[IndicatorIndex] = None,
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
                        event, logons, index):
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
                         "programs": dict(burst["programs"]),
                         "failureReasons": dict(burst["reasons"]),
                         "logonType": burst["logonType"]}))

    for spray_id, (origin, spray) in logons.updated_sprays.items():
        address = origin[3:] if origin.startswith("ip:") else ""
        hits.append((PASSWORD_SPRAY, spray_id, f"{spray_id}:{spray['count']}",
                     4625, datetime.fromtimestamp(spray["last"], timezone.utc),
                     [{"id": origin, "role": "source"}] if address else [], {
                         "sourceAddress": address,
                         "accountCount": len(spray["accounts"]),
                         "accounts": sorted(spray["accounts"])[:20],
                         "failedLogons": spray["count"],
                         "firstSeen": _seconds(spray["first"]),
                         "lastSeen": _seconds(spray["last"]),
                         "programs": dict(spray["programs"]),
                         "failureReasons": dict(spray["reasons"])}))

    completed_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    findings = []
    for rule, resource, source_id, event_id, when, entities, evidence in sorted(
            hits, key=lambda hit: hit[4]):
        listed = rule == LISTED_DOMAIN
        confidence, technique, _ = LISTED_DOMAIN_RULE if listed else RULES[rule]
        findings.append({
            "scanId": scan_id,
            "deviceId": device_id,
            "source": "windows-event-log",
            "sourceEventId": source_id,
            # The clock may have been set back since the event.
            "observedAt": _timestamp(min(when, completed_at)),
            "surface": "network" if listed else "endpoint",
            "category": "ioc" if listed else CATEGORIES.get(rule, "behavior"),
            "detectionMethod": ("signature" if listed or rule in CATEGORIES
                                else "behavioral"),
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
