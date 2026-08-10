from collections import Counter, defaultdict
from datetime import timedelta
from hashlib import sha1
from .models import Alert, SecurityEvent

BLOCKLIST = {"185.220.101.4", "45.155.205.233"}  # synthetic demo indicators

def _alert(rule: str, severity: str, ip: str, events: list[SecurityEvent], description: str, recommendation: str, confidence: int) -> Alert:
    ordered = sorted(events, key=lambda e: e.timestamp)
    fingerprint = f"{rule}:{ip}:{ordered[0].timestamp.date()}"
    return Alert(id=sha1(fingerprint.encode()).hexdigest()[:10], title=rule, severity=severity,
                 confidence=confidence, source_ip=ip, first_seen=ordered[0].timestamp,
                 last_seen=ordered[-1].timestamp, event_count=len(events),
                 description=description, recommendation=recommendation)

def detect(events: list[SecurityEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)

    for ip, group in by_ip.items():
        failed = [e for e in group if e.event_type in {"login", "auth"} and e.status in {401, 403}]
        if len(failed) >= 5 and max(e.timestamp for e in failed) - min(e.timestamp for e in failed) <= timedelta(minutes=15):
            users = len({e.username for e in failed if e.username})
            alerts.append(_alert("Possible password spray", "high", ip, failed,
                f"{len(failed)} failed authentication events across {users or 'unknown'} account(s) in 15 minutes.",
                "Temporarily block the source, review affected accounts, and require password resets where appropriate.", 92))

        requests = [e for e in group if e.event_type == "request"]
        if len(requests) >= 20 and max(e.timestamp for e in requests) - min(e.timestamp for e in requests) <= timedelta(minutes=1):
            alerts.append(_alert("Abnormal request burst", "medium", ip, requests,
                f"{len(requests)} requests arrived from one source within one minute.",
                "Validate whether this is expected automation; otherwise rate-limit the source and inspect its request paths.", 76))

        traversal = [e for e in group if ".." in e.path or "%2e%2e" in e.path.lower()]
        if traversal:
            alerts.append(_alert("Path traversal probe", "high", ip, traversal,
                "Requests contain path traversal markers and may be probing for exposed files.",
                "Confirm the web server rejects canonicalized traversal paths; block the IP and inspect access logs.", 96))

        if ip in BLOCKLIST:
            alerts.append(_alert("Known suspicious indicator", "critical", ip, group,
                "The source IP matches the project’s configured demonstration blocklist.",
                "Block the source at the edge, hunt for related activity, and retain logs for incident review.", 98))

    return sorted(alerts, key=lambda a: ({"critical": 0, "high": 1, "medium": 2, "low": 3}[a.severity], -a.confidence))
