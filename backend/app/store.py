"""Two stores behind one interface: a list for tests, Elasticsearch for the compose stack.

The Elasticsearch half is a query builder plus a thin HTTP client, so the shape of
what goes over the wire is testable without a running cluster.
"""

from __future__ import annotations

import json
from typing import Iterable, Protocol

import httpx

from .parser import Event

INDEX = "logsentinel-events"


class Store(Protocol):
    def ingest(self, events: Iterable[Event]) -> int: ...
    def search(self, source: str | None = None, ip: str | None = None, user: str | None = None,
               limit: int = 100) -> list[dict]: ...
    def count(self) -> int: ...


def matches(event: Event, source: str | None, ip: str | None, user: str | None) -> bool:
    if source and event.source != source:
        return False
    if ip and event.ip != ip:
        return False
    if user and event.user != user:
        return False
    return True


class InMemoryStore:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def ingest(self, events: Iterable[Event]) -> int:
        added = 0
        for event in events:
            self.events.append(event)
            added += 1
        self.events.sort(key=lambda item: (item.ts, item.id))
        return added

    def search(self, source: str | None = None, ip: str | None = None, user: str | None = None,
               limit: int = 100) -> list[dict]:
        found = [event.as_dict() for event in self.events if matches(event, source, ip, user)]
        return found[:limit]

    def count(self) -> int:
        return len(self.events)


def event_document(event: Event) -> dict:
    document = event.as_dict()
    document["@timestamp"] = document["ts"]
    return document


def search_body(source: str | None = None, ip: str | None = None, user: str | None = None,
                limit: int = 100) -> dict:
    filters = []
    if source:
        filters.append({"term": {"source": source}})
    if ip:
        filters.append({"term": {"ip": ip}})
    if user:
        filters.append({"term": {"user": user}})
    return {
        "size": limit,
        "sort": [{"@timestamp": "asc"}, {"id": "asc"}],
        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
    }


class ElasticStore:
    """Elasticsearch 8.x. Created by the API when ELASTIC_URL is set."""

    def __init__(self, url: str, client: httpx.Client | None = None) -> None:
        self.url = url.rstrip("/")
        self.client = client or httpx.Client(base_url=self.url, timeout=10.0)

    def ingest(self, events: Iterable[Event]) -> int:
        lines: list[str] = []
        added = 0
        for event in events:
            lines.append(json.dumps({"index": {"_index": INDEX, "_id": event.id}}))
            lines.append(json.dumps(event_document(event)))
            added += 1
        if not lines:
            return 0
        response = self.client.post(
            "/_bulk", content="\n".join(lines) + "\n", headers={"content-type": "application/x-ndjson"}
        )
        response.raise_for_status()
        return added

    def search(self, source: str | None = None, ip: str | None = None, user: str | None = None,
               limit: int = 100) -> list[dict]:
        response = self.client.post(f"/{INDEX}/_search", json=search_body(source, ip, user, limit))
        response.raise_for_status()
        return [hit["_source"] for hit in response.json()["hits"]["hits"]]

    def count(self) -> int:
        response = self.client.get(f"/{INDEX}/_count")
        response.raise_for_status()
        return int(response.json()["count"])
