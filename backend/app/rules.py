"""The ten detection rules, ported from the browser engine.

Same windows, same thresholds, same alert shape. `backend/tests/test_rules.py`
asserts that this port produces exactly the alert set the TypeScript engine
wrote to research/engine-alerts.json, so the two cannot drift apart quietly.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .parser import Event

MINUTE = timedelta(minutes=1)

RULES: list[dict] = [
    {"id": "LS-01", "name": "Repeated sign-in failures for one account", "severity": "high", "mitre": ["T1110.001"],
     "window": "10 min", "logic": "8 or more failed sign-ins for the same account from the same address inside 10 minutes."},
    {"id": "LS-02", "name": "Password spray across accounts", "severity": "high", "mitre": ["T1110.003"],
     "window": "10 min", "logic": "6 or more distinct accounts failing from a single address inside 10 minutes."},
    {"id": "LS-03", "name": "Sign-in succeeds after a failure burst", "severity": "critical", "mitre": ["T1078"],
     "window": "15 min", "logic": "A success for an account that failed 4 or more times from the same address in the previous 15 minutes."},
    {"id": "LS-04", "name": "Impossible travel", "severity": "high", "mitre": ["T1078"],
     "window": "per session pair", "logic": "Consecutive successes for one account more than 500 km apart that imply over 900 km/h."},
    {"id": "LS-05", "name": "SSH password brute force", "severity": "high", "mitre": ["T1110.001"],
     "window": "5 min", "logic": "15 or more failed SSH authentications from one address inside 5 minutes."},
    {"id": "LS-06", "name": "Injection payload in a request", "severity": "high", "mitre": ["T1190"],
     "window": "per request", "logic": "A query or path matching a SQL injection, script injection or traversal pattern."},
    {"id": "LS-07", "name": "Path enumeration", "severity": "medium", "mitre": ["T1595.002"],
     "window": "3 min", "logic": "30 or more requests from one address inside 3 minutes where at least 70% are 404 or 403."},
    {"id": "LS-08", "name": "Bulk download to one address", "severity": "high", "mitre": ["T1041"],
     "window": "10 min", "logic": "12 MB or more served to a single address inside 10 minutes."},
    {"id": "LS-09", "name": "Privilege change outside working hours", "severity": "medium", "mitre": ["T1098"],
     "window": "per event", "logic": "A successful role change between 22:00 and 06:00 UTC."},
    {"id": "LS-10", "name": "MFA push fatigue", "severity": "medium", "mitre": ["T1621"],
     "window": "10 min", "logic": "5 or more failed MFA challenges for one account inside 10 minutes."},
]

BY_ID = {rule["id"]: rule for rule in RULES}

INJECTION_PATTERNS = [
    ("UNION SELECT", re.compile(r"\bunion\b[\s+%]*\bselect\b", re.I)),
    ("script injection", re.compile(r"(<|%3c)\s*script|javascript:|onerror\s*=", re.I)),
    ("path traversal", re.compile(r"(\.\./){2,}|%2e%2e(%2f|/)", re.I)),
    ("time-based SQL", re.compile(r"\bsleep\s*\(\s*\d|\bbenchmark\s*\(", re.I)),
    ("tautology", re.compile(r"\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1", re.I)),
    ("schema probe", re.compile(r"information_schema|pg_catalog", re.I)),
]


@dataclass
class Alert:
    id: str
    rule_id: str
    rule_name: str
    severity: str
    ts: datetime
    last_ts: datetime
    entity_type: str
    entity: str
    summary: str
    mitre: list[str]
    evidence: list[str]
    metrics: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "rule": self.rule_id,
            "name": self.rule_name,
            "severity": self.severity,
            "ts": self.ts.isoformat().replace("+00:00", "Z"),
            "last_ts": self.last_ts.isoformat().replace("+00:00", "Z"),
            "entity": {"type": self.entity_type, "value": self.entity},
            "summary": self.summary,
            "mitre": self.mitre,
            "evidence": self.evidence,
            "metrics": self.metrics,
        }


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    lat1, lon1 = a
    lat2, lon2 = b
    dlat, dlon = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    h = math.sin(dlat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def _span(seconds: float) -> str:
    minutes = seconds / 60
    if minutes < 1:
        return f"{round(seconds)} s"
    return f"{minutes:.1f} min" if minutes < 10 else f"{round(minutes)} min"


class _Seq:
    def __init__(self) -> None:
        self.counts: dict[str, int] = defaultdict(int)

    def next(self, rule_id: str) -> int:
        self.counts[rule_id] += 1
        return self.counts[rule_id]


def _alert(rule: dict, seq: _Seq, entity_type: str, entity: str, events: list[Event], summary: str,
           metrics: dict) -> Alert:
    ordered = sorted(events, key=lambda event: event.ts)
    return Alert(
        id=f"{rule['id']}-{seq.next(rule['id']):03d}",
        rule_id=rule["id"],
        rule_name=rule["name"],
        severity=rule["severity"],
        ts=ordered[0].ts,
        last_ts=ordered[-1].ts,
        entity_type=entity_type,
        entity=entity,
        summary=summary,
        mitre=list(rule["mitre"]),
        evidence=[event.id for event in ordered[:40]],
        metrics=metrics,
    )


def _windows(events: list[Event], span: timedelta):
    """Yield (window_start, window_end) bursts, one per detection."""
    start = 0
    for end in range(len(events)):
        while events[end].ts - events[start].ts > span:
            start += 1
        yield start, end


def run_rules(events: list[Event]) -> tuple[list[Alert], dict[str, int]]:
    alerts: list[Alert] = []
    seq = _Seq()

    auth = [event for event in events if event.source == "idp"]
    failures = [event for event in auth if event.result == "failure" and event.user]
    successes = [event for event in auth if event.result == "success" and event.user]

    by_user_ip: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in failures:
        by_user_ip[(event.user, event.ip)].append(event)
    for (user, ip), group in by_user_ip.items():
        rule = BY_ID["LS-01"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 10 * MINUTE:
                start += 1
            window = group[start:end + 1]
            if len(window) >= 8:
                alerts.append(_alert(rule, seq, "ip", ip, window,
                                     f"{len(window)} failed sign-ins for {user} from {ip} in "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())}.",
                                     {"failures": len(window), "account": user}))
                start = end + 1

    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in failures:
        by_ip[event.ip].append(event)
    for ip, group in by_ip.items():
        rule = BY_ID["LS-02"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 10 * MINUTE:
                start += 1
            window = group[start:end + 1]
            accounts = {event.user for event in window}
            if len(accounts) >= 6:
                alerts.append(_alert(rule, seq, "ip", ip, window,
                                     f"{len(accounts)} accounts failed from {ip} inside "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())}, "
                                     f"{len(window)} attempts in total.",
                                     {"accounts": len(accounts), "failures": len(window)}))
                start = end + 1

    by_success: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in successes:
        by_success[(event.user, event.ip)].append(event)
    for (user, ip), group in by_success.items():
        rule = BY_ID["LS-03"]
        prior = by_user_ip.get((user, ip), [])
        for success in group:
            recent = [f for f in prior if f.ts <= success.ts and success.ts - f.ts <= 15 * MINUTE]
            if len(recent) >= 4:
                alerts.append(_alert(rule, seq, "user", user, recent + [success],
                                     f"{user} signed in from {ip} after {len(recent)} failures from the same address.",
                                     {"prior_failures": len(recent), "ip": ip}))

    by_user_success: dict[str, list[Event]] = defaultdict(list)
    for event in successes:
        if event.lat is not None and event.lon is not None:
            by_user_success[event.user].append(event)
    for user, group in by_user_success.items():
        rule = BY_ID["LS-04"]
        for index in range(1, len(group)):
            a, b = group[index - 1], group[index]
            km = haversine_km((a.lat, a.lon), (b.lat, b.lon))
            hours = (b.ts - a.ts).total_seconds() / 3600
            speed = km / hours if hours > 0 else math.inf
            if km > 500 and speed > 900:
                alerts.append(_alert(rule, seq, "user", user, [a, b],
                                     f"{user} signed in from {a.city} then {b.city}, {round(km)} km apart, "
                                     f"{_span((b.ts - a.ts).total_seconds())} later ({round(speed)} km/h).",
                                     {"distance_km": round(km), "implied_kmh": round(speed),
                                      "from": a.city or "?", "to": b.city or "?"}))

    ssh_failures: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source == "sshd" and event.result == "failure" and event.ip:
            ssh_failures[event.ip].append(event)
    for ip, group in ssh_failures.items():
        rule = BY_ID["LS-05"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 5 * MINUTE:
                start += 1
            window = group[start:end + 1]
            if len(window) >= 15:
                hosts = sorted({event.host for event in window if event.host})
                accounts = {event.user for event in window}
                alerts.append(_alert(rule, seq, "ip", ip, window,
                                     f"{len(window)} failed SSH passwords from {ip} in "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())} across "
                                     f"{len(accounts)} account names on {', '.join(hosts)}.",
                                     {"attempts": len(window), "accounts": len(accounts), "hosts": ", ".join(hosts)}))
                start = end + 1

    rule = BY_ID["LS-06"]
    for event in events:
        if event.source != "nginx" or not event.path:
            continue
        try:
            from urllib.parse import unquote
            probe = unquote(event.path)
        except Exception:  # noqa: BLE001 - a broken escape is still a payload to look at
            probe = event.path
        for name, pattern in INJECTION_PATTERNS:
            if pattern.search(probe):
                alerts.append(_alert(rule, seq, "ip", event.ip, [event],
                                     f"{name} in a request to {event.path[:70]} from {event.ip}, answered {event.status}.",
                                     {"pattern": name, "status": event.status or 0, "path": event.path}))
                break

    requests: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source == "nginx" and event.path:
            requests[event.ip].append(event)
    for ip, group in requests.items():
        rule = BY_ID["LS-07"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 3 * MINUTE:
                start += 1
            window = group[start:end + 1]
            missing = [event for event in window if event.status in (404, 403)]
            if len(window) >= 30 and len(missing) / len(window) >= 0.7:
                paths = len({event.path for event in window})
                share = round(len(missing) / len(window) * 100)
                alerts.append(_alert(rule, seq, "ip", ip, window,
                                     f"{len(window)} requests from {ip} in "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())}, {paths} distinct paths, "
                                     f"{share}% of them missing.",
                                     {"requests": len(window), "distinct_paths": paths, "not_found_pct": share}))
                start = end + 1

    served: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source == "nginx" and event.bytes_out:
            served[event.ip].append(event)
    for ip, group in served.items():
        rule = BY_ID["LS-08"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 10 * MINUTE:
                start += 1
            window = group[start:end + 1]
            total = sum(event.bytes_out or 0 for event in window)
            if total >= 12 * 1024 * 1024:
                alerts.append(_alert(rule, seq, "ip", ip, window,
                                     f"{total / 1024 / 1024:.1f} MB served to {ip} across {len(window)} requests in "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())}.",
                                     {"megabytes": round(total / 1024 / 1024, 1), "requests": len(window)}))
                start = end + 1

    rule = BY_ID["LS-09"]
    for event in auth:
        if event.kind != "role_change" or event.result != "success":
            continue
        hour = event.ts.astimezone(timezone.utc).hour
        if 6 <= hour < 22:
            continue
        clock = event.ts.astimezone(timezone.utc).strftime("%H:%M")
        alerts.append(_alert(rule, seq, "user", event.user or "unknown", [event],
                             f"{event.user} granted {event.role or 'a role'} at {clock} UTC from {event.ip}.",
                             {"hour_utc": hour, "role": event.role or "", "ip": event.ip}))

    mfa_failures: dict[str, list[Event]] = defaultdict(list)
    for event in auth:
        if event.kind == "mfa" and event.result == "failure" and event.user:
            mfa_failures[event.user].append(event)
    for user, group in mfa_failures.items():
        rule = BY_ID["LS-10"]
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > 10 * MINUTE:
                start += 1
            window = group[start:end + 1]
            if len(window) >= 5:
                addresses = sorted({event.ip for event in window})
                alerts.append(_alert(rule, seq, "user", user, window,
                                     f"{len(window)} rejected MFA pushes for {user} in "
                                     f"{_span((window[-1].ts - window[0].ts).total_seconds())} from "
                                     f"{', '.join(addresses)}.",
                                     {"failures": len(window), "addresses": len(addresses)}))
                start = end + 1

    alerts.sort(key=lambda alert: (alert.ts, alert.id))
    counts = {rule["id"]: 0 for rule in RULES}
    for alert in alerts:
        counts[alert.rule_id] += 1
    return alerts, counts
