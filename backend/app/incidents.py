"""Group alerts into cases the way the console does: same entity, 45 minutes."""

from __future__ import annotations

from datetime import timedelta

from .rules import Alert

WINDOW = timedelta(minutes=45)
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_incidents(alerts: list[Alert]) -> list[dict]:
    cases: list[dict] = []
    for alert in sorted(alerts, key=lambda item: item.ts):
        entities = {alert.entity, *([alert.metrics.get("ip")] if alert.metrics.get("ip") else [])}
        target = None
        for case in cases:
            if alert.ts - case["_last"] <= WINDOW and case["_entities"] & entities:
                target = case
                break
        if target is None:
            target = {
                "id": f"INC-{len(cases) + 1:02d}",
                "title": alert.entity,
                "severity": alert.severity,
                "first_ts": alert.ts,
                "_last": alert.last_ts,
                "_entities": set(entities),
                "alerts": [],
            }
            cases.append(target)
        target["alerts"].append(alert)
        target["_last"] = max(target["_last"], alert.last_ts)
        target["_entities"] |= entities
        if RANK[alert.severity] < RANK[target["severity"]]:
            target["severity"] = alert.severity

    out = []
    for case in cases:
        rules = sorted({alert.rule_id for alert in case["alerts"]})
        out.append(
            {
                "id": case["id"],
                "title": f"{case['title']} · {' + '.join(rules)}",
                "severity": case["severity"],
                "first_ts": case["first_ts"].isoformat().replace("+00:00", "Z"),
                "last_ts": case["_last"].isoformat().replace("+00:00", "Z"),
                "entities": sorted(case["_entities"]),
                "mitre": sorted({technique for alert in case["alerts"] for technique in alert.mitre}),
                "alert_count": len(case["alerts"]),
                "alerts": [alert.id for alert in case["alerts"]],
            }
        )
    out.sort(key=lambda item: (RANK[item["severity"]], item["first_ts"]))
    return out
