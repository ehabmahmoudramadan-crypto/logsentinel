"""Address reputation: a committed snapshot for the demo, a feed adapter for real use."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

import httpx

SNAPSHOT = Path(__file__).resolve().parents[2] / "public" / "corpus" / "ip-reputation.json"


class Provider(Protocol):
    def lookup(self, ip: str) -> dict | None: ...


class SnapshotProvider:
    """The fabricated snapshot that ships with the corpus. Says so in its own file."""

    def __init__(self, path: Path = SNAPSHOT) -> None:
        payload = json.loads(path.read_text())
        self.synthetic = bool(payload.get("synthetic"))
        self.note = payload.get("note", "")
        self.addresses: dict[str, dict] = payload.get("addresses", {})

    def lookup(self, ip: str) -> dict | None:
        row = self.addresses.get(ip)
        if row is None:
            return None
        return {**row, "synthetic": self.synthetic}


class FeedProvider:
    """Adapter for a plain-text blocklist feed (one address or CIDR per line).

    Not wired into the demo and not exercised by the tests: there is no key in
    this repository and no network in CI. It is here so the snapshot is a
    choice, not a dead end.
    """

    def __init__(self, url: str, client: httpx.Client | None = None) -> None:
        self.url = url
        self.client = client or httpx.Client(timeout=10.0)
        self._cache: set[str] | None = None

    def _load(self) -> set[str]:
        if self._cache is None:
            response = self.client.get(self.url)
            response.raise_for_status()
            self._cache = {
                line.strip().split()[0]
                for line in response.text.splitlines()
                if line.strip() and not line.startswith("#")
            }
        return self._cache

    def lookup(self, ip: str) -> dict | None:
        listed = ip in self._load()
        return {"org": "feed", "asn": "", "country": "", "listed": listed, "categories": ["feed"], "synthetic": False}
