"""Flags new or changed services, scheduled tasks, startup items and admins.

Read-only. The first scan only learns what is there, so it cannot tell whether
the machine was already compromised.
"""

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..baseline import Snapshot, compare, learn_new_kinds
from .protection_status import CollectorError, run_powershell

CONTEXT_COMMAND = (
    "$i=[Security.Principal.WindowsIdentity]::GetCurrent();"
    "$p=New-Object Security.Principal.WindowsPrincipal($i);"
    "ConvertTo-Json -Compress -InputObject @{Sid=$i.User.Value;Elevated="
    "$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}"
)
# Start mode is left out: Windows itself flips it on services such as BITS.
SERVICE_COMMAND = (
    "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Service |"
    " Select-Object Name,PathName,StartName)"
)
TASK_COMMAND = (
    "ConvertTo-Json -Compress -InputObject @(Get-ScheduledTask |"
    " ForEach-Object { [pscustomobject]@{"
    "Path=$_.TaskPath+$_.TaskName;"
    "User=[string]$_.Principal.UserId;"
    "RunLevel=[string]$_.Principal.RunLevel;"
    "Actions=(@($_.Actions | ForEach-Object {"
    " if ($_.Execute) { [string]$_.Execute+' '+$_.Arguments }"
    " else { 'COM '+$_.ClassId+' '+$_.Data } }) -join [string][char]10)"
    "} })"
)
# Files are hashed because a shortcut can be repointed without being renamed.
STARTUP_COMMAND = (
    "$r=@();"
    "foreach ($k in 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',"
    "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce',"
    "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce') {"
    " if (Test-Path -LiteralPath $k) { $i=Get-Item -LiteralPath $k;"
    " foreach ($n in $i.GetValueNames()) { $r+=[pscustomobject]@{"
    "Location=$k;Name=$n;Command=[string]$i.GetValue("
    "$n,$null,'DoNotExpandEnvironmentNames')} } } };"
    "foreach ($s in 'Startup','CommonStartup') {"
    " $d=[Environment]::GetFolderPath($s);"
    " if ($d -and (Test-Path -LiteralPath $d)) {"
    " foreach ($f in Get-ChildItem -LiteralPath $d -File -Force) {"
    " $r+=[pscustomobject]@{Location=$d;Name=$f.Name;"
    "Command='sha256:'+(Get-FileHash -LiteralPath $f.FullName).Hash} } } };"
    "ConvertTo-Json -Compress -InputObject @($r)"
)
# Found by SID because the group name is translated on non-English Windows.
# Get-LocalGroupMember is avoided: it fails if the group has an orphaned SID.
ADMIN_COMMAND = (
    "$g=(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544'))"
    ".Translate([Security.Principal.NTAccount]).Value.Split('\\')[-1];"
    "$a=[ADSI]('WinNT://'+$env:COMPUTERNAME+'/'+$g+',group');"
    "ConvertTo-Json -Compress -InputObject @(@($a.Invoke('Members')) |"
    " ForEach-Object { $t=$_.GetType();"
    " $b=[byte[]]$t.InvokeMember('objectSid','GetProperty',$null,$_,$null);"
    " [pscustomobject]@{"
    "Sid=[Security.Principal.SecurityIdentifier]::new($b,0).Value;"
    "Name=[string]$t.InvokeMember('Name','GetProperty',$null,$_,$null)} })"
)

# Per-user services get a new random suffix at every sign-in.
SESSION_SUFFIX = re.compile(r"_[0-9a-f]{4,}$")


def _text(row: Any, name: str) -> str:
    if not isinstance(row, dict) or name not in row:
        raise CollectorError(f"missing {name}")
    value = row[name]
    if value is not None and not isinstance(value, str):
        raise CollectorError(f"unexpected value for {name}")
    return value or ""


def resource_id(kind: str, name: str) -> str:
    """Build a typed ID. Windows treats these names as case-insensitive.

    Names that are empty or have outer spaces are quoted. The schema rejects
    them otherwise, letting one oddly named item break the whole scan.
    """
    name = name.lower()
    if not name or name != name.strip():
        name = json.dumps(name)
    return f"{kind}:{name}"


Item = Tuple[str, Dict[str, str]]


def _service(row: Any) -> Item:
    name = SESSION_SUFFIX.sub("_*", _text(row, "Name").lower())
    return name, {"command": _text(row, "PathName"),
                  "account": _text(row, "StartName")}


def _task(row: Any) -> Item:
    return _text(row, "Path"), {
        "command": _text(row, "Actions"), "account": _text(row, "User"),
        "runLevel": _text(row, "RunLevel")}


def _startup(row: Any) -> Item:
    return (_text(row, "Location") + "\\" + _text(row, "Name"),
            {"command": _text(row, "Command")})


def _admin(row: Any) -> Item:
    return _text(row, "Sid"), {"name": _text(row, "Name")}


# kind: (rule ID, command, parser, confidence, ATT&CK technique, may be empty)
# Installers and updates add most of these legitimately, hence low confidence.
RULES = {
    "service": ("ARK-BEH-001", SERVICE_COMMAND, _service, "low",
                "T1543.003", False),
    "task": ("ARK-BEH-002", TASK_COMMAND, _task, "low", "T1053.005", False),
    "startup": ("ARK-BEH-003", STARTUP_COMMAND, _startup, "low",
                "T1547.001", True),
    "admin": ("ARK-BEH-004", ADMIN_COMMAND, _admin, "medium", "T1098", False),
}


def _resources(kind: str, rows: Any, parse: Callable[[Any], Item],
               may_be_empty: bool) -> Dict[str, Dict[str, str]]:
    if not isinstance(rows, list) or not (rows or may_be_empty):
        raise CollectorError(f"no {kind} list returned")
    grouped: Dict[str, List[Dict[str, str]]] = {}
    for row in rows:
        name, attrs = parse(row)
        grouped.setdefault(resource_id(kind, name), []).append(attrs)
    # Items sharing an ID are merged, so a fake cannot hide behind a real one.
    return {rid: {field: "\n".join(sorted({item[field] for item in items}))
                  for field in items[0]}
            for rid, items in grouped.items()}


def collect(
    device_id: str,
    baseline: Optional[Snapshot] = None,
    run: Callable[[str], Any] = run_powershell,
    now: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Snapshot, Snapshot]:
    """Return (findings, scan summary, baseline to save, current snapshot).

    Changes are reported on every scan until baseline.accept() is used.
    Removals are not reported. A failed check is left out of completedRuleIds.
    """
    clock = now or datetime.now(timezone.utc)
    observed_at = _timestamp(clock)
    scan_id = str(uuid.uuid4())
    known = baseline or {}
    current: Snapshot = {}
    completed: List[str] = []
    learned: List[str] = []
    errors: Dict[str, str] = {}
    rule_for = {}

    try:
        context = run(CONTEXT_COMMAND)
        sid = _text(context, "Sid")
        elevated = context.get("Elevated")
        if not sid or not isinstance(elevated, bool):
            raise CollectorError("could not identify the current user")
    except CollectorError as exc:
        errors = {rule[0]: str(exc) for rule in RULES.values()}
    else:
        # Different users and privilege levels see different items, so each
        # gets its own baseline instead of a flood of false changes.
        suffix = f"@{sid}:{'elevated' if elevated else 'standard'}"
        for kind, rule in RULES.items():
            rule_id, command, parse, _, _, may_be_empty = rule
            try:
                found = _resources(kind, run(command), parse, may_be_empty)
            except CollectorError as exc:
                errors[rule_id] = str(exc)
                continue
            current[kind + suffix] = found
            rule_for[kind + suffix] = rule
            completed.append(rule_id)
            if kind + suffix not in known:
                learned.append(rule_id)

    findings = []
    for change in compare(known, current):
        if change.change == "removed":
            continue
        rule_id, _, _, confidence, technique, _ = rule_for[change.kind]
        findings.append({
            "scanId": scan_id,
            "deviceId": device_id,
            "source": "arkham-persistence",
            "sourceEventId": f"{scan_id}:{rule_id}:{change.resource_id}",
            "observedAt": observed_at,
            "surface": "endpoint",
            "category": "behavior",
            "detectionMethod": "behavioral",
            "ruleId": rule_id,
            "resourceId": change.resource_id,
            "entities": [],
            "confidence": confidence,
            "evidence": {
                "change": change.change,
                "changedFields": change.changed_fields,
                "before": change.before,
                "after": change.after,
                "baselineKind": change.kind,
                "attackTechnique": technique,
            },
        })

    summary = {
        "scanId": scan_id,
        "deviceId": device_id,
        "completedAt": _timestamp(now or datetime.now(timezone.utc)),
        "status": ("success" if not errors else
                   "partial" if completed else "failed"),
        "completedRuleIds": completed,
        "learnedRuleIds": learned,
        "errors": errors,
    }
    return findings, summary, learn_new_kinds(known, current), current


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
