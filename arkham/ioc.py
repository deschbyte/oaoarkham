"""Offline indicator comparison. No DNS, downloads or endpoint changes.

python -B -m arkham.ioc indicators.txt observations.txt
Both files contain one typed value per line: sha256:<hex>, ip:<address>, or
 domain:<ASCII hostname>. Blank lines and whole-line # comments are ignored.
Use a trusted, current list. A match is evidence for review, not proof of infection.
"""
import argparse
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .schema import validate_finding, validate_scan_summary

RULES = {'file': 'ARK-IOC-001', 'ip': 'ARK-IOC-002', 'domain': 'ARK-IOC-003'}
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def canonical(raw):
    """Return the resource ID shared with the correlation engine."""
    kind, _, value = raw.strip().partition(':')
    if not value or not value.isascii():
        raise ValueError('expected typed ASCII indicator')
    kind, value = kind.lower(), value.lower()
    if kind in ('sha256', 'file') and re.fullmatch('[0-9a-f]{64}', value):
        return 'file:' + value
    if kind == 'ip' and '%' not in value:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError('invalid IP address') from None
        return 'ip:' + str(getattr(addr, 'ipv4_mapped', None) or addr)
    if kind == 'domain':
        if value.endswith('.'):
            value = value[:-1]
        labels = value.split('.')
        if (len(value) <= 253 and len(labels) >= 2 and not labels[-1].isdigit()
                and all(_LABEL.fullmatch(label) for label in labels)):
            return 'domain:' + value
    raise ValueError('expected SHA-256, single IP or exact ASCII domain')


def _parse(lines):
    for n, raw in enumerate(lines, 1):
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        try:
            yield canonical(raw)
        except ValueError as exc:
            raise ValueError(f'line {n}: {exc}') from exc


class IndicatorIndex:
    def __init__(self, lines):
        self.values = frozenset(_parse(lines))
        if not self.values:
            raise ValueError('empty indicator list')

    @classmethod
    def load(cls, path):
        with Path(path).open(encoding='utf-8-sig') as lines:
            return cls(lines)

    def match(self, observations):
        # Consume the full stream so malformed trailing rows are never hidden.
        return sorted({item for item in _parse(observations) if item in self.values})

    def collect(self, device_id, observations, *, scan_id, observed_at):
        """One completed observation batch. Reuse scan_id on replay only."""
        common = dict(deviceId=device_id, scanId=scan_id)
        summary = validate_scan_summary(dict(common, completedAt=observed_at,
            status='success', completedRuleIds=list(RULES.values()), errors={}))
        findings = []
        for resource in self.match(observations):
            kind = resource.split(':', 1)[0]
            findings.append(validate_finding(dict(common, resourceId=resource,
                source='local-ioc', sourceEventId=scan_id + ':' + resource,
                ruleId=RULES[kind], category='ioc', detectionMethod='signature',
                surface='endpoint' if kind == 'file' else 'network',
                confidence='medium', observedAt=observed_at,
                evidence={'match': 'exact', 'indicator': resource})))
        return findings, summary


def check_list(lines):
    """Check format only, without echoing indicators or trusting their origin."""
    seen = set()
    counts = dict.fromkeys(RULES, 0)
    duplicates = invalid = 0
    bad_lines = []
    for number, raw in enumerate(lines, 1):
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        try:
            item = canonical(raw)
        except ValueError:
            invalid += 1
            if len(bad_lines) < 10:
                bad_lines.append(number)
            continue
        if item in seen:
            duplicates += 1
        else:
            seen.add(item)
            counts[item.partition(':')[0]] += 1
    return dict(valid=bool(seen) and not invalid, unique=len(seen), counts=counts,
                duplicates=duplicates, invalid=invalid, firstInvalidLines=bad_lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Compare local indicator and observation lists')
    parser.add_argument('indicators', type=Path)
    parser.add_argument('observations', nargs='?', type=Path)
    parser.add_argument('--check', action='store_true',
                        help='validate list format and report counts only; does not assess trust')
    parser.add_argument('--device', default='offline')
    args = parser.parse_args(argv)
    if args.check and args.observations is not None:
        parser.error('--check takes only an indicator list')
    if not args.check and args.observations is None:
        parser.error('provide observations or use --check')
    try:
        if args.check:
            with args.indicators.open(encoding='utf-8-sig') as lines:
                report = check_list(lines)
            print(json.dumps(report))
            if not report['valid']:
                parser.exit(1)
            return
        index = IndicatorIndex.load(args.indicators)
        with args.observations.open(encoding='utf-8-sig') as lines:
            rows, summary = index.collect(args.device, lines, scan_id=str(uuid4()),
                observed_at=datetime.now(timezone.utc).isoformat())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps({'findings': rows, 'summary': summary}))


if __name__ == '__main__':
    main()
