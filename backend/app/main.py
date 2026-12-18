"""FastAPI service for the same corpus and the same rules.

The browser does the work you can see on the published page. This service is the
half a static host cannot run: it ingests raw lines, keeps them (in Elasticsearch
when ELASTIC_URL is set), and serves events, alerts and cases over HTTP.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .incidents import build_incidents
from .parser import parse_source
from .reputation import SnapshotProvider
from .rules import RULES, run_rules
from .store import ElasticStore, InMemoryStore

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "ml" / "artifacts" / "model.json"

app = FastAPI(title="LogSentinel API", version="0.1.0")

store = InMemoryStore()
reputation = SnapshotProvider()


class IngestRequest(BaseModel):
    source: str = Field(pattern="^(idp|sshd|nginx)$")
    lines: list[str]


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "events": store.count(), "rules": len(RULES)}


@app.post("/ingest")
def ingest(request: IngestRequest) -> dict:
    events, issues = parse_source("\n".join(request.lines), request.source)
    store.ingest(events)
    alerts, counts = run_rules(store.events)
    return {
        "accepted": len(events),
        "rejected": issues,
        "events_total": store.count(),
        "alerts_total": len(alerts),
        "per_rule": counts,
    }


@app.get("/events")
def events(source: str | None = None, ip: str | None = None, user: str | None = None, limit: int = 100) -> dict:
    return {"events": store.search(source=source, ip=ip, user=user, limit=min(limit, 1000))}


@app.get("/alerts")
def alerts() -> dict:
    found, counts = run_rules(store.events)
    return {"alerts": [alert.as_dict() for alert in found], "per_rule": counts}


@app.get("/alerts/{alert_id}")
def alert(alert_id: str) -> dict:
    found, _ = run_rules(store.events)
    for item in found:
        if item.id == alert_id:
            return item.as_dict()
    raise HTTPException(status_code=404, detail="no such alert")


@app.get("/cases")
def cases() -> dict:
    found, _ = run_rules(store.events)
    return {"cases": build_incidents(found)}


@app.get("/reputation/{ip}")
def reputation_of(ip: str) -> dict:
    row = reputation.lookup(ip)
    return {"ip": ip, "entry": row, "source": "committed snapshot" if row else None, "note": reputation.note}


@app.get("/model")
def model() -> dict:
    if not MODEL.exists():
        raise HTTPException(status_code=404, detail="model.json has not been built")
    return json.loads(MODEL.read_text())


def build_store(elastic_url: str | None) -> InMemoryStore | ElasticStore:
    return ElasticStore(elastic_url) if elastic_url else InMemoryStore()
