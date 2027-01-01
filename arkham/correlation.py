"""Active incident snapshots; do not treat an unverified device-local ID as global."""
from datetime import timedelta
from uuid import uuid4

from .schema import timestamp, validate_incident


def _keys(a, verified):
    tenant = a.get('tenantId')
    device = a.get('deviceId')
    resources = {a['resourceId']} | {e['id'] for e in a['entities']}
    for resource in resources:
        yield ('local', tenant, device, a['surface'], resource)
        # Trusted resolver supplies tenant-scoped canonical IDs, never the finding.
        if tenant and (tenant, resource) in verified:
            yield ('verified', tenant, resource)


def correlate(active, verified_entities=()):
    """Assign incidentId on active alerts and return incidents keyed by ID.

    Earliest observation anchors each 60-minute window. Merge overlapping
    groups only when the combined span still fits. Preserve existing IDs
    across refreshes, assigning a fresh ID to a split-off group.
    """
    groups = {}
    index = {}
    anchors = {}
    ordered = sorted(active, key=lambda a: (timestamp(a['lastSeen']), a['alertId']))
    for n, alert in enumerate(ordered):
        when = timestamp(alert['lastSeen'])
        keys = set(_keys(alert, verified_entities))
        matches = {index[k] for k in keys if k in index and
                   when - anchors[index[k]] <= timedelta(hours=1)}
        root = min(matches, default=n)
        anchors.setdefault(root, when)
        group = groups.setdefault(root, [])
        for other in sorted(matches - {root}):
            for member in groups.pop(other):
                group.append(member)
                for key in _keys(member, verified_entities):
                    if index.get(key) == other:
                        index[key] = root
        group.append(alert)
        for key in keys:
            index[key] = root

    incidents = {}
    for group in groups.values():
        if len(group) == 1:
            group[0]['incidentId'] = None
            continue
        previous = [a['incidentId'] for a in group if a.get('incidentId') and a['incidentId'] not in incidents]
        iid = min(previous) if previous else str(uuid4())
        devices = {a.get('deviceId') for a in group}
        signals = {ref for a in group for ref in a['contributingSignals']}
        incidents[iid] = validate_incident(dict(
            incidentId=iid, tenantId=group[0].get('tenantId'),
            deviceId=devices.pop() if len(devices) == 1 else None,
            alertIds=sorted(a['alertId'] for a in group),
            contributingSignals=sorted(signals),
            firstSeen=min((a['firstSeen'] for a in group), key=timestamp),
            lastSeen=max((a['lastSeen'] for a in group), key=timestamp),
            status='open' if any(a['status'] == 'open' for a in group) else 'acknowledged',
            riskScore=max(a['riskScore'] for a in group)))
        for alert in group:
            alert['incidentId'] = iid
    return incidents
