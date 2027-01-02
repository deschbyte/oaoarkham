"""Loads a downloaded threat list next to the user's own indicators.txt.

Reads a file already on this PC and never uses the network. Accepted lines:

    127.0.0.1 bad.example    hosts-file format
    bad.example              one host or IP address per line

An import replaces the previous one and leaves indicators.txt alone. Web
addresses are skipped, not cut down to their host: a bad page on a shared site
does not make the whole site bad.
"""

import ipaddress
import os
import tempfile
import time
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

from .ioc import IndicatorIndex, canonical

OWN_LIST = "indicators.txt"
IMPORTED_LIST = "imported.txt"
STALE_DAYS = 7
LOCAL_NAMES = {"localhost", "localhost.localdomain", "local", "broadcasthost"}


def _address(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def parse(lines: Iterable[str]) -> Tuple[Set[str], int]:
    """Return (typed indicators, number of entries skipped)."""
    found: Set[str] = set()
    skipped = 0
    for raw in lines:
        words = raw.partition("#")[0].split()
        if len(words) > 1 and _address(words[0]):
            words = words[1:]  # hosts format, the address is only a sinkhole
        elif len(words) > 1:
            skipped += 1
            continue
        for word in words:
            if word.lower() in LOCAL_NAMES:
                continue
            address = _address(word)
            # Private addresses are this network, and would match all the time.
            if address and not address.is_global:
                skipped += 1
                continue
            try:
                found.add(canonical(("ip:" if address else "domain:") + word))
            except ValueError:
                skipped += 1
    return found, skipped


def import_list(folder: Path, source: Path) -> Tuple[int, int]:
    """Replace the imported list and return (entries, skipped).

    A file that is mostly unusable, such as a saved error page, is refused so
    it cannot replace a good list.
    """
    with source.open(encoding="utf-8-sig") as lines:
        found, skipped = parse(lines)
    if not found or skipped > len(found):
        raise ValueError(
            f"{source} does not look like a list of hosts ({len(found)} usable "
            f"entries, {skipped} not). The imported list was not changed")
    fd, temp_path = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("# Written by arkham import. The next one replaces it.\n")
            handle.writelines(item + "\n" for item in sorted(found))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, folder / IMPORTED_LIST)
    except BaseException:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise
    return len(found), skipped


def load_lists(folder: Path) -> Tuple[Optional[IndicatorIndex], List[str]]:
    """Return both lists as one index, or None, and any warnings."""
    values: Set[str] = set()
    warnings: List[str] = []
    for name in (OWN_LIST, IMPORTED_LIST):
        path = folder / name
        try:
            values |= IndicatorIndex.load(path).values
            if (name == IMPORTED_LIST and
                    time.time() - path.stat().st_mtime > STALE_DAYS * 86400):
                warnings.append(f"The imported threat list is more than "
                                f"{STALE_DAYS} days old, import a new one")
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            warnings.append(f"Cannot use the known-bad list {path}: {exc}")
    if values:
        return IndicatorIndex(values), warnings
    return None, warnings or [
        f"Known-bad matching is off, there is no list at {folder / OWN_LIST}"]
