"""Single-writer snapshots. Use a private local directory: evidence is plaintext.

Pass the same state_rules and verified_entities on each start. Advance collector
cursors only after process_scan succeeds. Reopen on a write error before retrying.
"""
import json
import os
from collections import OrderedDict
from pathlib import Path
from tempfile import NamedTemporaryFile

from .alerts import AlertEngine
from .schema import dedup_key, timestamp, validate_alert

MAX_SIGNALS = 32
MAX_EVENTS = 8192
MAX_RESOLVED = 256


class _Recent(OrderedDict):
    def add(self, ref):
        self[ref] = None
        if len(self) > MAX_EVENTS:
            self.popitem(last=False)


class StoredAlertEngine(AlertEngine):
    def __init__(self, path, **options):
        super().__init__(**options)
        self.path = Path(path)
        self._seen = _Recent()
        try:
            text = self.path.read_text(encoding='utf-8')
        except FileNotFoundError:
            return
        data = json.loads(text)
        if not isinstance(data, dict) or data.get('format') != 'arkham-state-1':
            raise ValueError('unsupported alert snapshot')
        for name in ('alerts', 'seen', 'completed'):
            if not isinstance(data.get(name), list):
                raise ValueError('missing snapshot list: ' + name)
        for item in data['alerts']:
            alert = validate_alert(item)
            aid = alert['alertId']
            key = dedup_key(alert)
            if aid in self.alerts:
                raise ValueError('duplicate alert ID')
            if alert['status'] != 'resolved':
                if key in self._active:
                    raise ValueError('duplicate active key')
                self._active[key] = alert
            alert['contributingSignals'] = alert['contributingSignals'][-MAX_SIGNALS:]
            self.alerts[aid] = alert
        for ref in data['seen']:
            if not isinstance(ref, str) or not ref:
                raise ValueError('invalid replay reference')
            self._seen.add(ref)
        for entry in data['completed']:
            if not isinstance(entry, list) or len(entry) != 4:
                raise ValueError('invalid completion record')
            tenant, device, rule, end = entry
            if not (tenant or device) or not isinstance(rule, str) or not rule:
                raise ValueError('invalid completion key')
            if any(v is not None and not isinstance(v, str) for v in (tenant, device)):
                raise ValueError('invalid scope')
            self._completed[((tenant, device), rule)] = timestamp(end)
        self._refresh()

    def _ingest(self, row):
        key = dedup_key(row)
        current = self._active.get(key)
        if current:
            # The global replay cache can turn over before a quiet alert's history.
            ref = json.dumps([*key, row['source'], row['sourceEventId']], separators=(',', ':'))
            if ref in current['contributingSignals']:
                return None
        aid = super()._ingest(row)
        alert = self._active.get(key)
        if alert:
            del alert['contributingSignals'][:-MAX_SIGNALS]
        return aid

    def save(self):
        closed = [aid for aid, a in self.alerts.items() if a['status'] == 'resolved']
        for aid in closed[:-MAX_RESOLVED]:
            del self.alerts[aid]
        data = dict(format='arkham-state-1', alerts=list(self.alerts.values()),
                    seen=list(self._seen), completed=[
                        [tenant, device, rule, end.isoformat()]
                        for ((tenant, device), rule), end in self._completed.items()])
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.path.parent, delete=False)
        try:
            with tmp:
                json.dump(data, tmp, allow_nan=False, separators=(',', ':'))
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, self.path)
        except BaseException:
            Path(tmp.name).unlink(missing_ok=True)
            raise

    def process_scan(self, findings, summary):
        notify = super().process_scan(findings, summary)
        self.save()
        return notify

    def acknowledge(self, alert_id):
        super().acknowledge(alert_id)
        self.save()

    def resolve(self, alert_id):
        super().resolve(alert_id)
        self.save()
