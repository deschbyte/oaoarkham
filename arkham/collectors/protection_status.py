"""Checks whether Microsoft Defender and Windows Firewall are protecting the PC.

Read-only: it runs two PowerShell Get- commands and changes nothing. Findings
are plain dicts following the v0.3 collector contract.
"""

import json
import os
import re
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

RULE_REALTIME = "ARK-HLT-001"
RULE_DEFINITIONS = "ARK-HLT-002"
RULE_FIREWALL = "ARK-CFG-001"

MAX_DEFINITION_AGE_DAYS = 7
TIMEOUT_SECONDS = 60

# In these modes another antivirus is the main one, so Defender's real-time
# protection being off is expected.
PASSIVE_MODES = {"passive mode", "sxs passive mode", "edr block mode"}

DEFENDER_COMMAND = (
    "Get-MpComputerStatus | Select-Object AMRunningMode,"
    "RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress"
)
# ActiveStore is the effective policy, including Group Policy.
FIREWALL_COMMAND = (
    "ConvertTo-Json -Compress -InputObject @(Get-NetFirewallProfile "
    "-PolicyStore ActiveStore | Select-Object Name,"
    "@{n='Enabled';e={$_.Enabled.ToString()}})"
)


class CollectorError(Exception):
    """A check could not be completed."""


def _short_error(stderr: str) -> str:
    """Keep PowerShell's message and drop its source-position details."""
    text = re.split(r"\r?\n(?:At line:|\s*\+ )", stderr.strip(), maxsplit=1)[0]
    text = " ".join(text.split())
    inner = re.search(r'Exception calling .*? argument\(s\): "(.+)"$', text)
    return (inner.group(1) if inner else text)[:300] or "PowerShell failed"


# Settings a user can change could make an administrator's PowerShell load code
# from that user's folders, so only these are passed on.
SAFE_ENVIRONMENT = (
    "ALLUSERSPROFILE", "APPDATA", "COMPUTERNAME", "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROGRAMDATA",
    "PROGRAMFILES", "SYSTEMDRIVE", "TEMP", "TMP", "USERDOMAIN", "USERNAME",
    "USERPROFILE")


def _system_folder() -> str:
    """Ask Windows, because the SystemRoot setting can be changed."""
    if os.name == "nt":
        import ctypes
        buffer = ctypes.create_unicode_buffer(260)
        if ctypes.windll.kernel32.GetSystemDirectoryW(buffer, 260):
            return buffer.value
    return r"C:\Windows\System32"


def _environment(system: str) -> Dict[str, str]:
    windows = os.path.dirname(system)
    kept = {name: os.environ[name] for name in SAFE_ENVIRONMENT
            if name in os.environ}
    return {**kept, "SystemRoot": windows, "windir": windows, "PATH": system}


def run_powershell(command: str) -> Any:
    """Run a fixed command and return its parsed JSON output."""
    # Full path, so a planted powershell.exe earlier in PATH is not used.
    system = _system_folder()
    exe = os.path.join(
        system, "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        result = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command",
             "$ErrorActionPreference='Stop'; "
             "$env:PSModulePath=\"$PSHOME\\Modules\"; [Console]::OutputEncoding="
             "New-Object Text.UTF8Encoding $false; " + command],
            capture_output=True, encoding="utf-8-sig", errors="replace",
            timeout=TIMEOUT_SECONDS, env=_environment(system),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CollectorError(f"PowerShell did not run: {exc}") from exc
    if result.returncode != 0:
        raise CollectorError(_short_error(result.stderr))
    try:
        return json.loads(result.stdout)
    except ValueError as exc:
        raise CollectorError("PowerShell returned invalid JSON") from exc


# Checks return a list of (resource ID, confidence, evidence), empty if healthy.
Problem = Tuple[str, str, Dict[str, Any]]


def check_realtime(status: Any) -> List[Problem]:
    enabled = _field(status, "RealTimeProtectionEnabled", bool)
    mode = _field(status, "AMRunningMode", str)
    if enabled or mode.strip().lower() in PASSIVE_MODES:
        return []
    # When Defender is not running at all, another antivirus may be in charge.
    confidence = "high" if mode.strip().lower() == "normal" else "medium"
    return [("protection:defender-realtime", confidence,
             {"realTimeProtectionEnabled": False, "runningMode": mode})]


def check_definitions(status: Any) -> List[Problem]:
    age = _field(status, "AntivirusSignatureAge", int)
    mode = _field(status, "AMRunningMode", str)
    if mode.strip().lower() in PASSIVE_MODES or age <= MAX_DEFINITION_AGE_DAYS:
        return []
    confidence = "high" if mode.strip().lower() == "normal" else "medium"
    return [("protection:defender-definitions", confidence,
             {"definitionAgeDays": age, "maxAgeDays": MAX_DEFINITION_AGE_DAYS,
              "runningMode": mode})]


def check_firewall(profiles: Any) -> List[Problem]:
    if not isinstance(profiles, list) or not profiles:
        raise CollectorError("no firewall profiles returned")
    problems = []
    for profile in profiles:
        name = _field(profile, "Name", str)
        enabled = _field(profile, "Enabled", str).lower()
        if enabled not in ("true", "false"):
            raise CollectorError(f"firewall state for {name} is {enabled}")
        if enabled == "false":
            problems.append((f"firewall:{name.lower()}", "high",
                             {"profile": name, "enabled": False}))
    return problems


def collect(
    device_id: str,
    run: Callable[[str], Any] = run_powershell,
    now: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Run every check and return (findings, scan summary).

    A check that fails is left out of completedRuleIds, so the alert layer does
    not mistake "could not check" for "fixed".
    """
    observed_at = (now or datetime.now(timezone.utc)).astimezone(
        timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scan_id = str(uuid.uuid4())
    findings: List[Dict[str, Any]] = []
    completed: List[str] = []
    errors: Dict[str, str] = {}

    sources = (
        ("windows-defender", DEFENDER_COMMAND, (
            (RULE_REALTIME, "protection_health", check_realtime),
            (RULE_DEFINITIONS, "protection_health", check_definitions),
        )),
        ("windows-firewall", FIREWALL_COMMAND, (
            (RULE_FIREWALL, "configuration", check_firewall),
        )),
    )
    for source, command, rules in sources:
        try:
            data = run(command)
        except CollectorError as exc:
            errors.update({rule_id: str(exc) for rule_id, _, _ in rules})
            continue
        for rule_id, category, check in rules:
            try:
                problems = check(data)
            except CollectorError as exc:
                errors[rule_id] = str(exc)
                continue
            completed.append(rule_id)
            for resource_id, confidence, evidence in problems:
                findings.append({
                    "scanId": scan_id,
                    "deviceId": device_id,
                    "source": source,
                    "sourceEventId": f"{scan_id}:{rule_id}:{resource_id}",
                    "observedAt": observed_at,
                    "surface": "endpoint",
                    "category": category,
                    "detectionMethod": "signature",
                    "ruleId": rule_id,
                    "resourceId": resource_id,
                    "entities": [],
                    "confidence": confidence,
                    "evidence": evidence,
                })

    status = "success" if not errors else "partial" if completed else "failed"
    summary = {
        "scanId": scan_id,
        "deviceId": device_id,
        "completedAt": observed_at if now else datetime.now(
            timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
        "completedRuleIds": completed,
        "errors": errors,
    }
    return findings, summary


def _field(data: Any, name: str, kind: type) -> Any:
    value = data.get(name) if isinstance(data, dict) else None
    if type(value) is not kind:
        raise CollectorError(f"missing or unexpected value for {name}")
    return value
