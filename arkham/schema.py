"""Arkham v0.3 JSON contracts. Validators return detached dicts or raise ValueError."""
import json
import re
from datetime import datetime, timezone

SCHEMA_VERSION = '0.3'
CATEGORIES = ('malware', 'pua', 'behavior', 'ioc', 'configuration', 'protection_health')
SURFACES = ('endpoint', 'identity', 'network', 'cloud')
METHODS = ('behavioral', 'signature', 'anomaly', 'ml', 'correlation')
CONFIDENCE = ('low', 'medium', 'high')


def severity_for(score):
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError('riskScore must be an integer from 0 to 100')
    return ('informational' if score < 10 else 'low' if score < 40 else
            'medium' if score < 70 else 'high' if score < 90 else 'critical')


def _record(raw):
    if not isinstance(raw, dict):
        raise ValueError('expected object')
    try:
        data = json.loads(json.dumps(raw, allow_nan=False))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('invalid JSON data') from exc
    if data != raw or data.setdefault('schemaVersion', SCHEMA_VERSION) != SCHEMA_VERSION:
        raise ValueError('non-JSON types or unsupported version')
    return data


def _text(value, name):
    if not isinstance(value, str) or not value.strip() or value.strip() != value:
        raise ValueError(name)
    return value


def _required(data, names):
    for name in names.split():
        _text(data.get(name), name)


def _choice(data, name, options):
    if data.get(name) not in options:
        raise ValueError(name)


def timestamp(value):
    """Require explicit timezone, compare instants in UTC."""
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)', value):
        raise ValueError('expected ISO timestamp with offset')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError('timestamp out of bounds') from exc


def _scope(data):
    for name in ('deviceId', 'tenantId'):
        if data.get(name) is not None:
            _text(data[name], name)
    if not (data.get('deviceId') or data.get('tenantId')):
        raise ValueError('deviceId or tenantId required')


def dedup_key(data):
    """Keep device and tenant namespaces distinct even for identical IDs."""
    _scope(data)
    return (data.get('tenantId'), data.get('deviceId'), data['ruleId'], data['resourceId'])


def _resource(value):
    kind, _, identifier = _text(value, 'resourceId').partition(':')
    if not re.fullmatch('[a-z][a-z0-9_-]*', kind) or not identifier.strip():
        raise ValueError('expected type:identifier')


def _signal(raw):
    data = _record(raw)
    _scope(data)
    _required(data, 'source ruleId resourceId')
    _resource(data['resourceId'])
    _choice(data, 'category', CATEGORIES)
    _choice(data, 'surface', SURFACES)
    _choice(data, 'detectionMethod', METHODS)
    _choice(data, 'confidence', CONFIDENCE)
    if not isinstance(data.get('evidence'), dict):
        raise ValueError('evidence')
    for name in ('modelVersion', 'baselineRef'):
        if data.get(name) is not None:
            _text(data[name], name)
    if 'relatedResources' in data or not isinstance(data.setdefault('entities', []), list):
        raise ValueError('use entities list')
    for entity in data['entities']:
        if not isinstance(entity, dict):
            raise ValueError('entity')
        _required(entity, 'id role')
        _resource(entity['id'])
    return data


def validate_finding(raw):
    data = _signal(raw)
    _required(data, 'sourceEventId scanId observedAt')
    timestamp(data['observedAt'])
    if {'riskScore', 'severity', 'alertId', 'incidentId', 'status', 'contributingSignals'} & data.keys():
        raise ValueError('collector cannot assign alert fields')
    return data


def _ids(data, key, allow_empty=False):
    items = data.get(key)
    if not isinstance(items, list) or (not items and not allow_empty):
        raise ValueError(key)
    for item in items:
        _text(item, key)
    if len(set(items)) != len(items):
        raise ValueError('duplicate ' + key)


def validate_scan_summary(raw):
    data = _record(raw)
    _scope(data)
    _required(data, 'scanId completedAt')
    timestamp(data['completedAt'])
    _choice(data, 'status', ('success', 'partial', 'failed'))
    _ids(data, 'completedRuleIds', allow_empty=True)
    return data


def _scored(data):
    _required(data, 'firstSeen lastSeen')
    if timestamp(data['firstSeen']) > timestamp(data['lastSeen']):
        raise ValueError('inverted time range')
    _choice(data, 'status', ('open', 'acknowledged', 'resolved'))
    _ids(data, 'contributingSignals')  # namespaced source event references
    expected = severity_for(data.get('riskScore'))
    if data.setdefault('severity', expected) != expected:
        raise ValueError('severity conflicts with riskScore')
    return data


def validate_alert(raw):
    data = _scored(_signal(raw))
    _required(data, 'alertId title recommendation lastScanId')
    if data.get('incidentId') is not None:
        _required(data, 'incidentId')
    if type(data.get('occurrences')) is not int or data['occurrences'] < 1:
        raise ValueError('occurrences')
    if data['detectionMethod'] == 'anomaly' and data['riskScore'] >= 40:
        raise ValueError('anomaly-only alerts cannot exceed low')
    return data


def validate_incident(raw):
    data = _scored(_record(raw))
    _scope(data)
    _required(data, 'incidentId')
    _ids(data, 'alertIds')
    return data
