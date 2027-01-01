"""Baseline storage and comparison.

A snapshot maps a kind ("service", "task", ...) to its resources, and each
resource ID to a dict of attributes:

    {"service": {"service:Spooler": {"path": "C:/Windows/..."}}}

A kind that could not be collected must be left out of the snapshot. An empty
dict means "collected, and there are none", which reports removals.
"""

import json
import os
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

FORMAT_VERSION = 1

Snapshot = Dict[str, Dict[str, Dict[str, Any]]]


class BaselineError(Exception):
    """The stored baseline exists but cannot be trusted."""


@dataclass(frozen=True)
class Change:
    kind: str
    resource_id: str
    change: str  # "added", "removed" or "modified"
    before: Optional[Dict[str, Any]]
    after: Optional[Dict[str, Any]]

    @property
    def changed_fields(self) -> List[str]:
        if self.before is None or self.after is None:
            return []
        keys = set(self.before) | set(self.after)
        missing = object()
        return sorted(
            k for k in keys
            if self.before.get(k, missing) != self.after.get(k, missing)
        )


def compare(baseline: Snapshot, current: Snapshot) -> List[Change]:
    """Return changes, in a stable order.

    Kinds missing from either side are skipped: one missing from the baseline
    has not been learned yet, and one missing from current was not collected.
    """
    changes = []
    for kind in sorted(set(baseline) & set(current)):
        old, new = baseline[kind], current[kind]
        for rid in sorted(set(old) | set(new)):
            if rid not in old:
                changes.append(Change(kind, rid, "added", None, new[rid]))
            elif rid not in new:
                changes.append(Change(kind, rid, "removed", old[rid], None))
            elif old[rid] != new[rid]:
                changes.append(Change(kind, rid, "modified", old[rid], new[rid]))
    return changes


def learn_new_kinds(baseline: Snapshot, current: Snapshot) -> Snapshot:
    """Add kinds seen for the first time, leaving known kinds untouched.

    Known kinds are never updated here, so a suspicious change cannot become
    normal just because it was scanned twice.
    """
    return {**current, **baseline}


def accept(baseline: Snapshot, current: Snapshot, kind: str,
           resource_id: str) -> Snapshot:
    """Return a copy of the baseline with one current resource marked normal."""
    return {**baseline, kind: {**baseline.get(kind, {}),
                               resource_id: current[kind][resource_id]}}


def load(path: str) -> Optional[Snapshot]:
    """Return the stored baseline, or None if there is none yet.

    Raises BaselineError for a damaged file. Treating that as a first run would
    silently accept the current state of the machine as normal.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc

    if not isinstance(data, dict) or data.get("version") != FORMAT_VERSION:
        raise BaselineError(f"unsupported baseline format in {path}")
    kinds = data.get("kinds")
    if not isinstance(kinds, dict) or not all(
        isinstance(resources, dict)
        and all(isinstance(attrs, dict) for attrs in resources.values())
        for resources in kinds.values()
    ):
        raise BaselineError(f"malformed baseline in {path}")
    return kinds


def save(path: str, snapshot: Snapshot) -> None:
    """Write the baseline atomically, so a crash cannot leave half a file."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"version": FORMAT_VERSION, "kinds": snapshot}, handle,
                      indent=2, sort_keys=True)
        os.replace(temp_path, path)
    except BaseException:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise
