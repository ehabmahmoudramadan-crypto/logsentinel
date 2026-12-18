#!/usr/bin/env python3
"""Generate the one-day log corpus that ships with LogSentinel.

Everything here is fabricated: the tenant, the people, the addresses and the
incidents. The point of committing the generator is that the corpus is
reproducible and its labels are written *before* any detector looks at it, not
back-filled to match whatever the rules happened to find.

    python3 research/generate_corpus.py

Output (all committed):
    public/corpus/auth.jsonl            identity provider events, JSON per line
    public/corpus/sshd.log              syslog lines from four hosts
    public/corpus/nginx-access.log      combined log format, one web tier
    public/corpus/manifest.json         file list, counts, day window
    public/corpus/ground-truth.json     which events belong to which campaign
    public/corpus/ip-reputation.json    a fabricated reputation snapshot

The seed is fixed, so the same corpus comes out every run.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261218
DAY_START = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
OUT = Path(__file__).resolve().parent.parent / "public" / "corpus"

CITIES = {
    "Berlin": (52.52, 13.40, "DE"),
    "Hamburg": (53.55, 9.99, "DE"),
    "Munich": (48.14, 11.58, "DE"),
    "Vienna": (48.21, 16.37, "AT"),
    "Zurich": (47.38, 8.54, "CH"),
    "Amsterdam": (52.37, 4.90, "NL"),
    "Paris": (48.86, 2.35, "FR"),
    "London": (51.51, -0.13, "GB"),
    "Lisbon": (38.72, -9.14, "PT"),
    "Warsaw": (52.23, 21.01, "PL"),
    "Stockholm": (59.33, 18.07, "SE"),
    "Helsinki": (60.17, 24.94, "FI"),
    "Cairo": (30.04, 31.24, "EG"),
    "Dubai": (25.20, 55.27, "AE"),
    "Lagos": (6.52, 3.38, "NG"),
    "Sofia": (42.70, 23.32, "BG"),
    "Bucharest": (44.43, 26.10, "RO"),
    "Singapore": (1.35, 103.82, "SG"),
    "Sao Paulo": (-23.55, -46.63, "BR"),
    "New York": (40.71, -74.01, "US"),
}

OFFICE_IP = "192.0.2.10"
VPN_IP = "192.0.2.31"

# name, username, home city, remote-heavy?, admin?
PEOPLE = [
    ("Rita Okonkwo", "r.okonkwo", "Berlin", False, True),
    ("Daniel Lindqvist", "d.lindqvist", "Helsinki", True, False),
    ("Marta Alvarez", "m.alvarez", "Lisbon", True, False),
    ("Sindre Haugen", "s.haugen", "Stockholm", False, True),
    ("Takeshi Nakamura", "t.nakamura", "Amsterdam", True, False),
    ("Ana Duarte", "a.duarte", "Lisbon", False, False),
    ("Kagiso Mbeki", "k.mbeki", "Berlin", True, False),
    ("Jonas Pryce", "j.pryce", "London", True, False),
    ("Lucie Fontaine", "l.fontaine", "Paris", True, False),
    ("Bisi Osei", "b.osei", "Berlin", False, False),
    ("Anneke de Vries", "a.devries", "Amsterdam", True, False),
    ("Piotr Zawadzki", "p.zawadzki", "Warsaw", False, True),
    ("Elena Petrova", "e.petrova", "Sofia", True, False),
    ("Marco Bianchi", "m.bianchi", "Vienna", False, False),
    ("Sara Lindgren", "s.lindgren", "Stockholm", True, False),
    ("Noor Haddad", "n.haddad", "Dubai", True, False),
    ("Omar Farouk", "o.farouk", "Cairo", True, False),
    ("Hannah Weiss", "h.weiss", "Munich", False, False),
    ("Tomas Keller", "t.keller", "Zurich", False, True),
    ("Yara Nasser", "y.nasser", "Cairo", True, False),
    ("Felix Brandt", "f.brandt", "Hamburg", False, False),
    ("Ines Rocha", "i.rocha", "Lisbon", True, False),
    ("Kwame Mensah", "k.mensah", "Lagos", True, False),
    ("Sofia Marchetti", "s.marchetti", "Vienna", False, False),
    ("Lars Nyberg", "l.nyberg", "Helsinki", False, False),
    ("Grace Tan", "g.tan", "Singapore", True, False),
    ("Rafael Costa", "r.costa", "Sao Paulo", True, False),
    ("Megan Doyle", "m.doyle", "New York", True, False),
    ("Ivan Iliev", "i.iliev", "Bucharest", False, False),
    ("Clara Vogel", "c.vogel", "Berlin", False, False),
    ("Bilal Sari", "b.sari", "Berlin", False, False),
    ("Elif Demir", "e.demir", "Munich", True, False),
    ("Jan Kral", "j.kral", "Warsaw", False, False),
    ("Aisha Bello", "a.bello", "Lagos", True, False),
    ("Tom Weber", "t.weber", "Hamburg", False, False),
    ("Nina Berger", "n.berger", "Zurich", False, False),
    ("Oskar Novak", "o.novak", "Vienna", False, False),
    ("Fatima Zahra", "f.zahra", "Paris", True, False),
    ("Sam Reid", "s.reid", "London", False, False),
    ("Mila Kovac", "m.kovac", "Bucharest", True, False),
]

UAS = {
    "chrome": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "firefox": "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "edge": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "safari": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
}

SERVICES = ["sso", "mail", "vpn", "wiki", "git"]

WEB_PATHS = [
    ("/", 0.14), ("/pricing", 0.04), ("/docs/api", 0.06), ("/app/dashboard", 0.12),
    ("/app/shipments", 0.11), ("/app/shipments/4821", 0.07), ("/app/customs", 0.06),
    ("/api/v1/shipments", 0.09), ("/api/v1/rates", 0.05), ("/static/app.js", 0.07),
    ("/static/app.css", 0.05), ("/health", 0.04), ("/login", 0.05), ("/app/invoices", 0.05),
]

HOSTS = ["auth-01", "web-01", "web-02", "db-01"]

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def haversine(a, b):
    from math import asin, cos, radians, sin, sqrt

    lat1, lon1 = a
    lat2, lon2 = b
    dlat, dlon = radians(lat2 - lat1), radians(lon2 - lon1)
    h = sin(dlat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2
    return 2 * 6371.0 * asin(sqrt(h))


class Builder:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.idp = []   # dicts
        self.sshd = []  # dicts
        self.web = []   # dicts
        self.labels = {}  # campaign id -> list of (source, index) placeholders resolved later
        self.campaign_events = {}  # campaign -> list of dicts (with "campaign" key set)

    # ---------- writers ----------
    def auth(self, ts, **kw):
        self.idp.append({"ts": ts, **kw})

    def ssh(self, ts, host, pid, message):
        self.sshd.append({"ts": ts, "host": host, "pid": pid, "message": message})

    def http(self, ts, ip, user, method, path, status, size, ua, rt):
        self.web.append({
            "ts": ts, "ip": ip, "user": user, "method": method, "path": path,
            "status": status, "size": size, "ua": ua, "rt": rt,
        })

    def tag(self, campaign, events):
        for e in events:
            e["campaign"] = campaign


def between(rng, start_h, end_h):
    """A UTC time on the corpus day between two fractional hours."""
    return DAY_START + timedelta(hours=start_h, minutes=rng.random() * (end_h - start_h) * 60)


def geo_of(city):
    lat, lon, cc = CITIES[city]
    return {"city": city, "country": cc, "lat": lat, "lon": lon}


def build():
    rng = random.Random(SEED)
    b = Builder(rng)
    people = {p[1]: {"name": p[0], "home": p[2], "remote": p[3], "admin": p[4]} for p in PEOPLE}
    usernames = list(people)

    # ---------- background: identity provider ----------
    # Three people are travelling on this day and get their sign-ins written by
    # hand further down, so the background loop leaves them alone. Without that,
    # the corpus would claim the same person was in Berlin and Dubai minutes
    # apart, and the impossible-travel rule would be right to fire.
    travelling = {"n.haddad", "o.farouk", "s.haugen"}
    for user in usernames:
        if user in travelling:
            continue
        p = people[user]
        ua = UAS[rng.choice(list(UAS))]
        work_from_home = p["remote"] and rng.random() < 0.55
        city = p["home"] if work_from_home else "Berlin"
        ip = rng.choice([f"198.51.100.{rng.randint(20, 90)}", f"198.51.100.{rng.randint(91, 160)}"]) if work_from_home else OFFICE_IP
        if not work_from_home:
            city = "Berlin"

        # main login, occasionally a second one after lunch
        for _ in range(1 + (1 if rng.random() < 0.3 else 0)):
            ts = between(rng, 6.0, 17.5)
            b.auth(
                ts=ts, event="login", result="success", user=user, ip=ip, geo=geo_of(city),
                ua=ua, mfa="passkey" if rng.random() < 0.7 else "totp", service=rng.choice(SERVICES),
                session="%08x" % rng.getrandbits(32),
            )

        # a handful of honest typos across the day
        for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
            ts = between(rng, 6.0, 17.5)
            b.auth(
                ts=ts, event="login", result="failure", user=user, ip=ip, geo=geo_of(city),
                ua=ua, mfa="none", service=rng.choice(SERVICES), session=None,
            )

        # admins open SSH sessions from the office
        if p["admin"]:
            for _ in range(rng.randint(1, 3)):
                ts = between(rng, 6.5, 17.0)
                host = rng.choice(["auth-01", "db-01"])
                pid = rng.randint(2000, 9000)
                b.ssh(ts, host, pid,
                      f"Accepted publickey for {user} from {OFFICE_IP} port {rng.randint(30000, 60000)} ssh2: ED25519 SHA256:"
                      + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(43)))
                b.ssh(ts + timedelta(seconds=1), host, pid,
                      f"pam_unix(sshd:session): session opened for user {user} by (uid=0)")
                b.ssh(ts + timedelta(minutes=rng.randint(3, 40)), host, pid,
                      f"pam_unix(sshd:session): session closed for user {user}")

    # internet background noise: single SSH guesses from addresses nobody recognises,
    # the way any host with port 22 open collects them. Never more than three from one
    # address, so nothing here should reach a burst threshold.
    noise_ips = [f"198.51.100.{n}" for n in range(200, 232)] + [f"203.0.113.{n}" for n in range(140, 176)]
    for _ in range(190):
        ip = rng.choice(noise_ips)
        user = rng.choice(["root", "admin", "ubuntu", "git", "postgres", "test", "pi", "oracle", "ftpuser", "www"])
        ts = between(rng, 0.0, 24.0)
        pid = rng.randint(900, 9000)
        roll = rng.random()
        if roll < 0.55:
            b.ssh(ts, "auth-01", pid, f"Failed password for invalid user {user} from {ip} port {rng.randint(33000, 65000)} ssh2")
        elif roll < 0.8:
            b.ssh(ts, "auth-01", pid, f"Invalid user {user} from {ip} port {rng.randint(33000, 65000)}")
        elif roll < 0.93:
            b.ssh(ts, "auth-01", pid, f"Connection closed by authenticating user {user} {ip} port {rng.randint(33000, 65000)} [preauth]")
        else:
            b.ssh(ts, "web-02", pid, f"Disconnected from invalid user {user} {ip} port {rng.randint(33000, 65000)} [preauth]")

    # a contractor who works over the corporate VPN and leaves a session open
    b.ssh(DAY_START + timedelta(hours=9, minutes=51), "db-01", 4412,
          f"Accepted publickey for m.kovac from {VPN_IP} port 52144 ssh2: ED25519 SHA256:" + "K" * 43)
    b.ssh(DAY_START + timedelta(hours=15, minutes=8), "db-01", 4412,
          "pam_unix(sshd:session): session closed for user m.kovac")

    # a business trip: one user works from Dubai all day, one from Cairo
    for user, city in (("n.haddad", "Dubai"), ("o.farouk", "Cairo")):
        for h in (7.5, 12.0, 16.0):
            b.auth(ts=DAY_START + timedelta(hours=h, minutes=rng.randint(0, 50)), event="login", result="success",
                   user=user, ip=f"198.51.100.{rng.randint(20, 160)}", geo=geo_of(city), ua=UAS["chrome"],
                   mfa="passkey", service="sso", session="%08x" % rng.getrandbits(32))

    # one employee on a corporate VPN egress that a public blocklist happens to list
    b.auth(ts=DAY_START + timedelta(hours=10, minutes=42), event="login", result="success", user="t.nakamura",
           ip="198.51.100.203", geo=geo_of("Amsterdam"), ua=UAS["firefox"], mfa="totp", service="vpn",
           session="%08x" % rng.getrandbits(32))

    # a legitimate long-haul travel day that must NOT read as impossible travel
    b.auth(ts=DAY_START + timedelta(hours=5, minutes=10), event="login", result="success", user="s.haugen",
           ip="192.0.2.10", geo=geo_of("Berlin"), ua=UAS["edge"], mfa="passkey", service="sso",
           session="%08x" % rng.getrandbits(32))
    for hour, minute in ((13, 40), (15, 5), (17, 20)):
        b.auth(ts=DAY_START + timedelta(hours=hour, minutes=minute), event="login", result="success",
               user="s.haugen", ip="198.51.100.77", geo=geo_of("Cairo"), ua=UAS["edge"], mfa="passkey",
               service="sso", session="%08x" % rng.getrandbits(32))

    # ---------- background: web tier ----------
    paths, weights = zip(*WEB_PATHS)
    for _ in range(3600):
        ts = between(rng, 5.5, 18.5)
        if rng.random() < 0.62:
            ip, user = OFFICE_IP, None
        else:
            user = rng.choice(usernames)
            ip = f"198.51.100.{rng.randint(20, 160)}"
        path = rng.choices(paths, weights)[0]
        status = 200 if rng.random() > 0.03 else rng.choice([301, 304, 404])
        size = rng.randint(180, 24000) if status == 200 else rng.randint(0, 400)
        b.http(ts, ip, user, rng.choice(["GET", "GET", "GET", "POST"]), path, status, size,
               UAS[rng.choice(list(UAS))], round(rng.uniform(0.008, 0.9), 3))

    # night-time health checks from the monitoring box
    for i in range(96):
        b.http(DAY_START + timedelta(minutes=15 * i + 3), "192.0.2.5", None, "GET", "/health", 200, 62,
               "kube-probe/1.29", 0.004)

    # ---------- campaigns ----------

    # C1 - SSH password brute force against the jump host
    c1 = []
    ts = DAY_START + timedelta(hours=3, minutes=12, seconds=4)
    for i in range(90):
        user = ["root", "admin", "oracle", "deploy", "test", "ubuntu"][i % 6]
        pid = 24000 + i
        e = {"ts": ts, "host": "auth-01", "pid": pid,
             "message": f"Failed password for invalid user {user} from 203.0.113.44 port {51000 + i} ssh2"}
        b.sshd.append(e)
        c1.append(e)
        ts += timedelta(seconds=rng.randint(4, 22))
    b.tag("C1", c1)

    # C2 - password spray against the identity provider, then one success
    c2 = []
    spray_targets = ["m.alvarez", "a.duarte", "i.rocha", "s.marchetti", "t.weber", "n.berger", "o.novak", "s.reid", "j.kral"]
    ts = DAY_START + timedelta(hours=8, minutes=41, seconds=9)
    for i, user in enumerate(spray_targets):
        e = {"ts": ts, "event": "login", "result": "failure", "user": user, "ip": "203.0.113.61",
             "geo": geo_of("Sofia"), "ua": "python-requests/2.31.0", "mfa": "none", "service": "sso", "session": None}
        b.idp.append(e)
        c2.append(e)
        ts += timedelta(seconds=rng.randint(20, 55))
    for _ in range(4):
        e = {"ts": ts, "event": "login", "result": "failure", "user": "m.alvarez", "ip": "203.0.113.61",
             "geo": geo_of("Sofia"), "ua": "python-requests/2.31.0", "mfa": "none", "service": "sso", "session": None}
        b.idp.append(e)
        c2.append(e)
        ts += timedelta(seconds=rng.randint(15, 40))
    e = {"ts": ts + timedelta(minutes=4), "event": "login", "result": "success", "user": "m.alvarez",
         "ip": "203.0.113.61", "geo": geo_of("Sofia"), "ua": "python-requests/2.31.0", "mfa": "totp",
         "service": "sso", "session": "9b1f%04x" % rng.getrandbits(16)}
    b.idp.append(e)
    c2.append(e)
    # and the session is used to pull an invoice list
    for i in range(6):
        e2 = {"ts": ts + timedelta(minutes=6 + i), "ip": "203.0.113.61", "user": None, "method": "GET",
              "path": f"/api/v1/invoices?page={i + 1}", "status": 200, "size": rng.randint(9000, 40000),
              "ua": "python-requests/2.31.0", "rt": round(rng.uniform(0.2, 0.7), 3)}
        b.web.append(e2)
        c2.append(e2)
    b.tag("C2", c2)

    # C3 - impossible travel: Helsinki, then Lagos 17 minutes later
    c3 = []
    e = {"ts": DAY_START + timedelta(hours=11, minutes=2, seconds=31), "event": "login", "result": "success",
         "user": "d.lindqvist", "ip": "198.51.100.34", "geo": geo_of("Helsinki"), "ua": UAS["safari"],
         "mfa": "passkey", "service": "sso", "session": "aa01%04x" % rng.getrandbits(16)}
    b.idp.append(e); c3.append(e)
    e = {"ts": DAY_START + timedelta(hours=11, minutes=19, seconds=12), "event": "login", "result": "success",
         "user": "d.lindqvist", "ip": "198.51.100.168", "geo": geo_of("Lagos"), "ua": UAS["firefox"],
         "mfa": "totp", "service": "mail", "session": "aa02%04x" % rng.getrandbits(16)}
    b.idp.append(e); c3.append(e)
    e = {"ts": DAY_START + timedelta(hours=11, minutes=24, seconds=2), "event": "role_change", "result": "success",
         "user": "d.lindqvist", "ip": "198.51.100.168", "geo": geo_of("Lagos"), "ua": UAS["firefox"],
         "mfa": "none", "service": "sso", "session": "aa02", "role": "expense-approver"}
    b.idp.append(e); c3.append(e)
    b.tag("C3", c3)

    # C4 - web exploitation attempt, then a large export from the same address
    c4 = []
    ts = DAY_START + timedelta(hours=14, minutes=5, seconds=11)
    probes = [
        ("/product?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", 500, 512,
         "sqlmap/1.7.2#stable (https://sqlmap.org)"),
        ("/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", 200, 4210,
         "Mozilla/5.0 (X11; Linux x86_64) sqlmap"),
        ("/../../../../etc/passwd", 403, 180, "sqlmap/1.7.2#stable (https://sqlmap.org)"),
        ("/api/v1/shipments?sort=id%20AND%20SLEEP(5)", 500, 340, "sqlmap/1.7.2#stable (https://sqlmap.org)"),
        ("/admin/../admin/config.php", 404, 210, "sqlmap/1.7.2#stable (https://sqlmap.org)"),
        ("/product?id=1%20OR%201=1", 200, 5120, "sqlmap/1.7.2#stable (https://sqlmap.org)"),
    ]
    for path, status, size, ua in probes:
        e = {"ts": ts, "ip": "203.0.113.77", "user": None, "method": "GET", "path": path, "status": status,
             "size": size, "ua": ua, "rt": round(rng.uniform(0.4, 5.2), 3)}
        b.web.append(e); c4.append(e)
        ts += timedelta(seconds=rng.randint(25, 90))
    for i in range(7):
        e = {"ts": DAY_START + timedelta(hours=14, minutes=12, seconds=5 + i * 40), "ip": "203.0.113.77",
             "user": None, "method": "GET", "path": f"/api/v1/export?chunk={i}", "status": 200,
             "size": rng.randint(2_600_000, 3_600_000), "ua": "python-requests/2.31.0",
             "rt": round(rng.uniform(1.2, 4.4), 3)}
        b.web.append(e); c4.append(e)
    b.tag("C4", c4)

    # C5 - path enumeration from an address nobody has seen before
    c5 = []
    ts = DAY_START + timedelta(hours=19, minutes=30, seconds=2)
    words = ["admin", "backup", "config", "db", "old", "test", "dev", "staging", "wp-admin", "phpmyadmin",
             "api", "v1", "v2", "internal", "private", "uploads", "files", "logs", "metrics", "debug"]
    for i in range(60):
        e = {"ts": ts, "ip": "198.51.100.140", "user": None, "method": "GET",
             "path": f"/{rng.choice(words)}/{rng.choice(words)}{rng.choice(['', '.php', '.bak', '/'])}",
             "status": 404 if rng.random() < 0.88 else 403, "size": 162, "ua": "gobuster/3.6",
             "rt": round(rng.uniform(0.05, 0.3), 3)}
        b.web.append(e); c5.append(e)
        ts += timedelta(seconds=rng.uniform(0.8, 3.4))
    b.tag("C5", c5)

    # C6 - MFA fatigue against one account
    c6 = []
    ts = DAY_START + timedelta(hours=21, minutes=5, seconds=44)
    for i in range(7):
        e = {"ts": ts, "event": "mfa", "result": "failure", "user": "k.mbeki", "ip": "203.0.113.91",
             "geo": geo_of("Amsterdam"), "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X)",
             "mfa": "push", "service": "sso", "session": None}
        b.idp.append(e); c6.append(e)
        ts += timedelta(seconds=rng.randint(35, 80))
    e = {"ts": ts + timedelta(seconds=30), "event": "login", "result": "success", "user": "k.mbeki",
         "ip": "203.0.113.91", "geo": geo_of("Amsterdam"),
         "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X)", "mfa": "push", "service": "sso",
         "session": "cc07%04x" % rng.getrandbits(16)}
    b.idp.append(e); c6.append(e)
    b.tag("C6", c6)

    # C7 - a role grant at 02:38 by an account that has never done one
    c7 = []
    e = {"ts": DAY_START + timedelta(hours=2, minutes=38, seconds=19), "event": "role_change", "result": "success",
         "user": "j.pryce", "ip": "198.51.100.19", "geo": geo_of("London"), "ua": UAS["chrome"],
         "mfa": "totp", "service": "sso", "session": "dd09", "role": "payment-approver", "target": "j.pryce"}
    b.idp.append(e); c7.append(e)
    b.tag("C7", c7)

    # C8 - low and slow: one guess every ~15 minutes from rotating addresses
    c8 = []
    ts = DAY_START + timedelta(hours=1, minutes=7, seconds=12)
    for i in range(24):
        ip = f"203.0.113.{120 + (i % 5)}"
        e = {"ts": ts, "event": "login", "result": "failure", "user": "a.devries", "ip": ip,
             "geo": geo_of("Bucharest"), "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) curl/8.5.0",
             "mfa": "none", "service": "vpn", "session": None}
        b.idp.append(e); c8.append(e)
        ts += timedelta(minutes=15, seconds=rng.randint(0, 40))
    b.tag("C8", c8)

    return b, people


def render(b: Builder):
    """Sort each source, assign ids, serialise, and collect labels."""
    labels = {}
    attack_ids = []

    def sort_key(e):
        return e["ts"]

    # identity provider
    b.idp.sort(key=sort_key)
    idp_lines = []
    for i, e in enumerate(b.idp):
        eid = f"idp-{i + 1:04d}"
        if "campaign" in e:
            labels.setdefault(e["campaign"], []).append(eid)
            attack_ids.append(eid)
        row = {
            "ts": e["ts"].strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event": e["event"],
            "result": e["result"],
            "user": e["user"],
            "ip": e["ip"],
            "geo": e["geo"],
            "ua": e["ua"],
            "mfa": e["mfa"],
            "service": e["service"],
            "session": e["session"],
        }
        for extra in ("role", "target"):
            if extra in e:
                row[extra] = e[extra]
        idp_lines.append(json.dumps(row, separators=(",", ":")))

    # sshd
    b.sshd.sort(key=sort_key)
    ssh_lines = []
    for i, e in enumerate(b.sshd):
        eid = f"sshd-{i + 1:04d}"
        if "campaign" in e:
            labels.setdefault(e["campaign"], []).append(eid)
            attack_ids.append(eid)
        stamp = f"{MONTHS[e['ts'].month - 1]} {e['ts'].day:2d} {e['ts'].strftime('%H:%M:%S')}"
        ssh_lines.append(f"{stamp} {e['host']} sshd[{e['pid']}]: {e['message']}")

    # web
    b.web.sort(key=sort_key)
    web_lines = []
    for i, e in enumerate(b.web):
        eid = f"web-{i + 1:04d}"
        if "campaign" in e:
            labels.setdefault(e["campaign"], []).append(eid)
            attack_ids.append(eid)
        stamp = e["ts"].strftime("%d/%b/%Y:%H:%M:%S +0000")
        user = e["user"] or "-"
        web_lines.append(
            f'{e["ip"]} - {user} [{stamp}] "{e["method"]} {e["path"]} HTTP/1.1" {e["status"]} {e["size"]} '
            f'"-" "{e["ua"]}" rt={e["rt"]}'
        )

    # two lines that a parser has to reject, so the unparsed state is real
    ssh_lines.append("Dec 17 04:02:11 auth-01 sshd[24188]: Failed password for invalid user")
    web_lines.append('203.0.113.61 - - [17/Dec/2026:08:44:12 +0000] "GET /api/v1/rates HTTP/1.1" 200')

    return idp_lines, ssh_lines, web_lines, labels, attack_ids


def campaigns_meta(b: Builder, labels):
    names = {
        "C1": ("SSH password brute force against auth-01", ["T1110.001"], ["LS-05"], "203.0.113.44"),
        "C2": ("Password spray against the identity provider, then one success", ["T1110.003", "T1078"],
               ["LS-02", "LS-03"], "203.0.113.61"),
        "C3": ("Impossible travel on a single account", ["T1078", "T1550"], ["LS-04"], "198.51.100.168"),
        "C4": ("Web exploitation probes, then a bulk export", ["T1190", "T1041"], ["LS-06", "LS-08"], "203.0.113.77"),
        "C5": ("Path enumeration from an unseen address", ["T1046", "T1595"], ["LS-07"], "198.51.100.140"),
        "C6": ("MFA fatigue, then an approved push", ["T1621", "T1078"], ["LS-10"], "203.0.113.91"),
        "C7": ("Role grant at 02:38 from a finance account", ["T1098"], ["LS-09"], "198.51.100.19"),
        "C8": ("Low-and-slow guessing from five rotating addresses", ["T1110.001"], [], "203.0.113.120-124"),
    }
    out = []
    for cid, ids in labels.items():
        name, mitre, rules, ip = names[cid]
        out.append({
            "id": cid, "name": name, "mitre": mitre, "expected_rules": rules, "ip": ip,
            "event_count": len(ids),
        })
    out.sort(key=lambda c: c["id"])
    return out


def reputation():
    """A fabricated reputation snapshot. Says so in the file."""
    rows = {
        OFFICE_IP: {"org": "Ashgrove Logistics (HQ NAT)", "asn": "AS64500", "country": "DE", "listed": False, "categories": []},
        "192.0.2.5": {"org": "Ashgrove monitoring", "asn": "AS64500", "country": "DE", "listed": False, "categories": []},
        "192.0.2.31": {"org": "Ashgrove VPN pool", "asn": "AS64500", "country": "DE", "listed": False, "categories": []},
        "203.0.113.44": {"org": "Cherry VPS", "asn": "AS64511", "country": "NL", "listed": True, "categories": ["ssh-bruteforce"]},
        "203.0.113.61": {"org": "Iliad Hosting", "asn": "AS64512", "country": "BG", "listed": True, "categories": ["credential-stuffing"]},
        "203.0.113.77": {"org": "Serverius", "asn": "AS64513", "country": "RU", "listed": True, "categories": ["web-attack"]},
        "203.0.113.91": {"org": "M247", "asn": "AS64514", "country": "NL", "listed": True, "categories": ["mfa-fatigue"]},
        "203.0.113.120": {"org": "Residential proxy pool", "asn": "AS64515", "country": "RO", "listed": False, "categories": []},
        "203.0.113.121": {"org": "Residential proxy pool", "asn": "AS64515", "country": "RO", "listed": False, "categories": []},
        "203.0.113.122": {"org": "Residential proxy pool", "asn": "AS64515", "country": "RO", "listed": False, "categories": []},
        "203.0.113.123": {"org": "Residential proxy pool", "asn": "AS64515", "country": "RO", "listed": False, "categories": []},
        "203.0.113.124": {"org": "Residential proxy pool", "asn": "AS64515", "country": "RO", "listed": False, "categories": []},
        "198.51.100.140": {"org": "Greenhost", "asn": "AS64516", "country": "NL", "listed": False, "categories": []},
        "198.51.100.203": {"org": "Tor exit relay", "asn": "AS64517", "country": "NL", "listed": True, "categories": ["anonymiser"]},
        "198.51.100.19": {"org": "BT Consumer", "asn": "AS64518", "country": "GB", "listed": False, "categories": []},
        "198.51.100.34": {"org": "Elisa", "asn": "AS64519", "country": "FI", "listed": False, "categories": []},
        "198.51.100.168": {"org": "MTN Nigeria", "asn": "AS64520", "country": "NG", "listed": False, "categories": []},
        "198.51.100.77": {"org": "Telecom Egypt", "asn": "AS64521", "country": "EG", "listed": False, "categories": []},
    }
    return {
        "synthetic": True,
        "note": (
            "Fabricated reputation data written by research/generate_corpus.py. Every address is in a "
            "documentation range (RFC 5737) and no lookup was made. The backend has a real provider "
            "adapter for a public feed; this file is the demo's stand-in, and the console labels it as such."
        ),
        "addresses": rows,
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    b, _people = build()
    idp_lines, ssh_lines, web_lines, labels, attack_ids = render(b)

    (OUT / "auth.jsonl").write_text("\n".join(idp_lines) + "\n", encoding="utf-8")
    (OUT / "sshd.log").write_text("\n".join(ssh_lines) + "\n", encoding="utf-8")
    (OUT / "nginx-access.log").write_text("\n".join(web_lines) + "\n", encoding="utf-8")

    manifest = {
        "tenant": "ashgrove-logistics",
        "generated_by": "research/generate_corpus.py",
        "seed": SEED,
        "day_start": "2026-12-17T00:00:00Z",
        "day_end": "2026-12-18T00:00:00Z",
        "timezone": "UTC",
        "files": [
            {"path": "auth.jsonl", "source": "idp", "format": "jsonl", "events": len(idp_lines),
             "description": "Identity provider: sign-ins, MFA challenges and role changes."},
            {"path": "sshd.log", "source": "sshd", "format": "syslog", "events": len(ssh_lines),
             "description": "Four Linux hosts: sshd authentication lines."},
            {"path": "nginx-access.log", "source": "nginx", "format": "combined", "events": len(web_lines),
             "description": "One web tier: nginx combined format with request time."},
        ],
        "expected_parse_errors": 2,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    ground_truth = {
        "generated_by": "research/generate_corpus.py",
        "seed": SEED,
        "written_before_detection": True,
        "note": (
            "Labels were produced by the generator as it wrote the events, so no detector could have "
            "shaped them. Every event not listed in labels_by_campaign is background traffic."
        ),
        "campaigns": campaigns_meta(b, labels),
        "labels_by_campaign": labels,
        "attack_event_ids": sorted(attack_ids),
    }
    (OUT / "ground-truth.json").write_text(json.dumps(ground_truth, indent=2) + "\n", encoding="utf-8")
    (OUT / "ip-reputation.json").write_text(json.dumps(reputation(), indent=2) + "\n", encoding="utf-8")

    total = len(idp_lines) + len(ssh_lines) + len(web_lines)
    print(f"idp {len(idp_lines)}  sshd {len(ssh_lines)}  web {len(web_lines)}  total {total}")
    print(f"attack events {len(attack_ids)}  campaigns {len(labels)}")


if __name__ == "__main__":
    main()
