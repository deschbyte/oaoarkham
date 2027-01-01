"""Single-writer alert snapshots. Use a private local directory: evidence is plaintext.

StoredAlertEngine(path, state_rules=...) loads on construction and saves after
public mutations. On write failure the last committed file remains authoritative;
reopen before retrying. Source cursors must prevent replays beyond the cache.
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
        for tenant, device, rule, end in data['completed']:
            if not (tenant or device) or not isinstance(rule, str) or not rule:
                raise ValueError('invalid completion key')
            if any(v is not None and not isinstance(v, str) for v in (tenant, device)):
                raise ValueError('invalid scope')
            self._completed[((tenant, device), rule)] = timestamp(end)
        # Correlation builds a derived snapshot when installed (PR #4).
        if hasattr(self, '_refresh'):
            self._refresh()

    def _ingest(self, row):
        key = dedup_key(row)
        current = self._active.get(key)
        if current:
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
        finally:
            try:
                os.unlink(tmp.name)
            except FileNotFoundError:
                pass

    def process_scan(self, findings, summary):
        self._in_scan = True
        try:
            notify = super().process_scan(findings, summary)
        finally:
            self._in_scan = False
        self.save()
        return notify

    def acknowledge(self, alert_id):
        super().acknowledge(alert_id)
        self.save()

    def resolve(self, alert_id):
        super().resolve(alert_id)
        if not getattr(self, '_in_scan', False):
            self.save()
