"""In-memory alert lifecycle. Pass complete batches in chronological order."""
from json import dumps
from uuid import uuid4

from .schema import (dedup_key, timestamp, validate_alert, validate_finding,
                     validate_scan_summary)


def _scope(row):
    return row.get('tenantId'), row.get('deviceId')


def _score(row):
    if row['detectionMethod'] in ('anomaly', 'ml'):
        return {'low': 10, 'medium': 20, 'high': 35}[row['confidence']]
    base = {'malware': 65, 'pua': 35, 'ioc': 45, 'configuration': 25,
            'protection_health': 45, 'behavior': 50}[row['category']]
    return base + {'low': -15, 'medium': 0, 'high': 15}[row['confidence']]


class AlertEngine:
    def __init__(self, state_rules=(), verified_entities=()):
        self.verified_entities = frozenset(verified_entities)
        self.incidents = {}
        self.state_rules = set(state_rules)
        self.alerts = {}
        self._active = {}
        self._seen = set()
        self._completed = {}

    def _refresh(self):
        from .correlation import correlate
        self.incidents = correlate(self._active.values(), self.verified_entities)

    def acknowledge(self, alert_id):
        alert = self.alerts[alert_id]
        if alert['status'] == 'open':
            alert['status'] = 'acknowledged'
            self._refresh()

    def resolve(self, alert_id):
        alert = self.alerts[alert_id]
        if alert['status'] != 'resolved':
            self._close(alert)
            self._refresh()

    def _close(self, alert):
        alert['status'] = 'resolved'
        alert['incidentId'] = None
        del self._active[dedup_key(alert)]

    def process_scan(self, findings, summary):
        """Return notification IDs and refresh the active incidents snapshot."""
        notify = self._apply_scan(findings, summary)
        self._refresh()
        return notify

    def _apply_scan(self, findings, summary):
        """Return new/escalated IDs. Missing or errored checks never clear alerts."""
        s = validate_scan_summary(summary)
        errors = s.get('errors', {})
        if not isinstance(errors, dict) or any(not isinstance(v, str) for v in errors.values()):
            raise ValueError('errors must map rule IDs to messages')
        rows = [validate_finding(row) for row in findings]
        scope = _scope(s)
        end = timestamp(s['completedAt'])
        present = set()
        for row in rows:
            if (_scope(row) != scope or row['scanId'] != s['scanId'] or
                    timestamp(row['observedAt']) > end):
                raise ValueError('finding outside scan')
            present.add(dedup_key(row))
        notify = []
        for row in sorted(rows, key=lambda r: timestamp(r['observedAt'])):
            last = self._completed.get((scope, row['ruleId']))
            if last is not None and end <= last:
                continue
            aid = self._ingest(row)
            if aid and aid not in notify:
                notify.append(aid)
        if s['status'] == 'failed':
            return notify
        clearable = self.state_rules.intersection(s['completedRuleIds']).difference(errors)
        for rule in clearable:
            key = (scope, rule)
            if key in self._completed and end <= self._completed[key]:
                continue
            self._completed[key] = end
            for a in list(self._active.values()):
                if (_scope(a) == scope and a['ruleId'] == rule and
                        a['category'] in ('configuration', 'protection_health') and
                        a['lastScanId'] != s['scanId'] and timestamp(a['lastSeen']) < end and
                        dedup_key(a) not in present):
                    self._close(a)
        return notify

    def _ingest(self, row):
        key = dedup_key(row)
        ref = dumps([*key, row['source'], row['sourceEventId']], separators=(',', ':'))
        if ref in self._seen:
            return None
        old = self._active.get(key)
        score = _score(row)
        when = row['observedAt']
        if old is None:
            alert = dict(alertId=str(uuid4()), incidentId=None, title=row['ruleId'],
                         recommendation='Review source evidence and protection status.',
                         firstSeen=when, lastSeen=when, lastScanId=row['scanId'],
                         status='open', occurrences=0, contributingSignals=[])
        else:
            alert = dict(old)
            if timestamp(when) >= timestamp(old['lastSeen']):
                alert.update(lastSeen=when, lastScanId=row['scanId'])
            if timestamp(when) < timestamp(old['firstSeen']):
                alert['firstSeen'] = when
        if old is None or score > old['riskScore'] or (score == old['riskScore'] and when == alert['lastSeen']):
            for field in ('source', 'ruleId', 'resourceId', 'category', 'surface', 'detectionMethod',
                          'confidence', 'entities', 'evidence', 'deviceId', 'tenantId', 'modelVersion', 'baselineRef'):
                alert[field] = row.get(field)
            alert['riskScore'] = score
            alert.pop('severity', None)
        alert['occurrences'] += 1
        alert['contributingSignals'] = alert['contributingSignals'] + [ref]
        alert = validate_alert(alert)
        self._seen.add(ref)
        self.alerts[alert['alertId']] = self._active[key] = alert
        # A distinct log record is a new occurrence, unlike repeated state scans.
        # The source-event replay check above runs before this decision.
        repeat_event = (alert['status'] == 'acknowledged'
                        and row['source'] == 'windows-event-log'
                        and row['category'] == 'behavior')
        if not old or repeat_event or alert['severity'] != old['severity']:
            alert['status'] = 'open'
            return alert['alertId']
        return None
