"""Parse the three log formats into one event shape.

This is the same grammar the browser engine uses (src/lib/parse.ts). It exists
here so the API can ingest a live stream, and so a test can prove the two
implementations agree on the committed corpus.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
)}
YEAR = 2026

SSHD = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*(?P<message>.*)$"
)
NGINX = re.compile(
    r'^(?P<ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<stamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+'
    r'"[^"]*"\s+"(?P<ua>[^"]*)"(?:\s+rt=(?P<rt>[\d.]+))?'
)


@dataclass
class Event:
    id: str
    ts: datetime
    source: str
    kind: str
    ip: str
    raw: str
    line: int
    host: str | None = None
    user: str | None = None
    city: str | None = None
    country: str | None = None
    lat: float | None = None
    lon: float | None = None
    ua: str | None = None
    service: str | None = None
    result: str | None = None
    mfa: str | None = None
    role: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    bytes_out: int | None = None
    rt: float | None = None
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "ts": self.ts.isoformat().replace("+00:00", "Z"),
            "source": self.source,
            "kind": self.kind,
            "host": self.host,
            "user": self.user,
            "ip": self.ip,
            "city": self.city,
            "country": self.country,
            "lat": self.lat,
            "lon": self.lon,
            "ua": self.ua,
            "service": self.service,
            "result": self.result,
            "mfa": self.mfa,
            "role": self.role,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "bytes": self.bytes_out,
            "rt": self.rt,
        }


class ParseError(ValueError):
    pass


def _syslog_ts(mon: str, day: str, clock: str) -> datetime:
    month = MONTHS.get(mon)
    if month is None:
        raise ParseError(f"unknown month {mon}")
    hh, mm, ss = (int(part) for part in clock.split(":"))
    return datetime(YEAR, month + 1, int(day), hh, mm, ss, tzinfo=timezone.utc)


def _nginx_ts(stamp: str) -> datetime:
    match = re.match(r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})$", stamp.strip())
    if not match:
        raise ParseError(f"unreadable timestamp {stamp}")
    day, mon, year, hh, mm, ss, offset = match.groups()
    month = MONTHS.get(mon)
    if month is None:
        raise ParseError(f"unknown month {mon}")
    sign = -1 if offset[0] == "-" else 1
    minutes = sign * (int(offset[1:3]) * 60 + int(offset[3:5]))
    naive = datetime(int(year), month + 1, int(day), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
    return naive - timedelta(minutes=minutes)


def parse_auth(raw: str, event_id: str, line: int) -> Event:
    row = json.loads(raw)
    if "ts" not in row or "ip" not in row:
        raise ParseError("missing ts or ip")
    ts = datetime.strptime(row["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    geo = row.get("geo") or {}
    kind = "mfa" if row.get("event") == "mfa" else "role_change" if row.get("event") == "role_change" else "auth"
    return Event(
        id=event_id, ts=ts, source="idp", kind=kind, ip=row["ip"], raw=raw, line=line,
        user=row.get("user"), city=geo.get("city"), country=geo.get("country"),
        lat=geo.get("lat"), lon=geo.get("lon"), ua=row.get("ua"), service=row.get("service"),
        result=row.get("result"), mfa=row.get("mfa"), role=row.get("role"),
    )


def parse_sshd(raw: str, event_id: str, line: int) -> Event:
    match = SSHD.match(raw)
    if not match:
        raise ParseError("not an sshd syslog line")
    ts = _syslog_ts(match["mon"], match["day"], match["time"])
    message = match["message"]
    base = dict(id=event_id, ts=ts, source="sshd", raw=raw, line=line, host=match["host"], service="ssh")

    for pattern, result in (
        (r"^Failed password for (?:invalid user )?(\S+) from (\S+) port", "failure"),
        (r"^Accepted (?:password|publickey) for (\S+) from (\S+) port", "success"),
        (r"^Invalid user (\S+) from (\S+) port", "failure"),
        (r"^Connection closed by authenticating user (\S+) (\S+) port", "failure"),
        (r"^Disconnected from invalid user (\S+) (\S+) port", "failure"),
    ):
        found = re.match(pattern, message)
        if found:
            user, ip = found.group(1), found.group(2)
            return Event(kind="ssh", user=user, ip=ip, result=result, **base)

    session = re.match(r"^pam_unix\(sshd:session\): session (opened|closed) for user (\S+)", message)
    if session:
        return Event(kind="session", user=session.group(2), ip="", result=None, **base)
    raise ParseError("sshd line did not match a known message")


def parse_nginx(raw: str, event_id: str, line: int) -> Event:
    match = NGINX.match(raw)
    if not match:
        raise ParseError("not a combined-format request line")
    ts = _nginx_ts(match["stamp"])
    user = match["user"]
    return Event(
        id=event_id, ts=ts, source="nginx", kind="http", ip=match["ip"], raw=raw, line=line,
        user=None if user == "-" else user, method=match["method"], path=match["path"],
        status=int(match["status"]), bytes_out=0 if match["bytes"] == "-" else int(match["bytes"]),
        rt=float(match["rt"]) if match["rt"] else None, ua=match["ua"],
    )


PARSERS = {"idp": parse_auth, "sshd": parse_sshd, "nginx": parse_nginx}
PREFIX = {"idp": "idp", "sshd": "sshd", "nginx": "web"}


def parse_source(text: str, source: str) -> tuple[list[Event], list[dict]]:
    events: list[Event] = []
    issues: list[dict] = []
    for index, raw in enumerate(text.splitlines()):
        if not raw.strip():
            continue
        event_id = f"{PREFIX[source]}-{len(events) + 1:04d}"
        try:
            events.append(PARSERS[source](raw, event_id, index + 1))
        except (ParseError, ValueError, KeyError) as error:
            issues.append({"source": source, "line": index + 1, "reason": str(error), "raw": raw})
    return events, issues


def parse_corpus(files: Iterable[tuple[str, str]]) -> tuple[list[Event], list[dict]]:
    events: list[Event] = []
    issues: list[dict] = []
    for source, text in files:
        parsed, rejected = parse_source(text, source)
        events.extend(parsed)
        issues.extend(rejected)
    events.sort(key=lambda event: (event.ts, event.id))
    return events, issues
