"""Compares running programs, connections and looked-up names with a bad list.

Read-only, and nothing leaves the PC. It sees what is there at the moment of the
scan, so a short connection between scans can be missed. Browsers that use
their own secure DNS do not show up in the Windows DNS cache.
"""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..ioc import RULES, IndicatorIndex, canonical
from .protection_status import CollectorError, run_powershell

MAX_PLACES = 20

CONNECTION_COMMAND = (
    "$n=@{};Get-Process | ForEach-Object { $n[[int]$_.Id]=$_.ProcessName };"
    "ConvertTo-Json -Compress -InputObject @(Get-NetTCPConnection |"
    " Where-Object { $_.RemoteAddress -notin '0.0.0.0','::','127.0.0.1','::1' } |"
    " ForEach-Object { [pscustomobject]@{"
    "Address=[string]$_.RemoteAddress;Port=[int]$_.RemotePort;"
    "Process=[string]$n[[int]$_.OwningProcess]} })"
)
DNS_COMMAND = (
    "ConvertTo-Json -Compress -InputObject @(Get-DnsClientCache |"
    " ForEach-Object { [string]$_.Entry; [string]$_.Name } |"
    " Where-Object { $_ } | Sort-Object -Unique)"
)
PROGRAM_COMMAND = (
    "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process |"
    " ForEach-Object { [string]$_.ExecutablePath } |"
    " Where-Object { $_ } | Sort-Object -Unique)"
)

# (typed value, where it was seen)
Observation = Tuple[str, str]


def hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _rows(data: Any, kind: type) -> List[Any]:
    if not isinstance(data, list) or not all(isinstance(r, kind) for r in data):
        raise CollectorError("unexpected output")
    return data


def _connections(run: Callable[[str], Any]) -> List[Observation]:
    # IPv6 link-local addresses end in a zone such as %12, which is not part of
    # the address.
    return [(f"ip:{str(row.get('Address')).partition('%')[0]}",
             f"{row.get('Process') or 'unknown program'}, port {row.get('Port')}")
            for row in _rows(run(CONNECTION_COMMAND), dict)]


def _names(run: Callable[[str], Any]) -> List[Observation]:
    return [(f"domain:{name}", "Windows DNS cache")
            for name in _rows(run(DNS_COMMAND), str)]


def collect(
    device_id: str,
    index: IndicatorIndex,
    part: str,
    run: Callable[[str], Any] = run_powershell,
    now: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Check "network" or "files" and return (findings, scan summary).

    They are separate because hashing every running program is slower.
    """
    seen: Dict[str, List[str]] = {}
    completed: List[str] = []
    errors: Dict[str, str] = {}
    reduced: Dict[str, str] = {}

    def files(run: Callable[[str], Any]) -> List[Observation]:
        found = []
        for path in _rows(run(PROGRAM_COMMAND), str):
            try:
                found.append((f"file:{hash_file(path)}", path))
            except OSError:
                reduced[RULES["file"]] = (
                    "Reduced coverage, some running programs could not be read")
        if not found:
            raise CollectorError("no running program could be read")
        return found

    checks = {"network": (("ip", _connections), ("domain", _names)),
              "files": (("file", files),)}[part]
    for kind, observe in checks:
        try:
            observations = observe(run)
        except CollectorError as exc:
            errors[RULES[kind]] = str(exc)
            reduced.pop(RULES[kind], None)
            continue
        completed.append(RULES[kind])
        for raw, place in observations:
            try:
                places = seen.setdefault(canonical(raw), [])
            except ValueError:
                # DNS names such as _ldap._tcp are normal, and no list can
                # contain them. An unusable address is a real gap.
                if kind == "ip":
                    reduced[RULES[kind]] = (
                        "Reduced coverage, some connection addresses "
                        "could not be read")
                continue
            if place not in places and len(places) < MAX_PLACES:
                places.append(place)

    observed_at = (now or datetime.now(timezone.utc)).astimezone(
        timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings, summary = index.collect(
        device_id, list(seen), scan_id=str(uuid.uuid4()),
        observed_at=observed_at)
    for finding in findings:
        places = seen[finding["resourceId"]]
        finding["evidence"]["seenIn"] = places
        if part == "files":
            # The same form Defender findings use, so the two can be linked.
            finding["entities"] = [{"id": f"path:{place.lower()}",
                                    "role": "target"} for place in places]
    summary.update(
        completedRuleIds=completed, errors=errors, reducedCoverage=reduced,
        status=("failed" if not completed else
                "partial" if errors or reduced else "success"))
    return findings, summary
