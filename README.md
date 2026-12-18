# LogSentinel

A security monitoring console for one honest day of logs. The published page parses a committed corpus of SSH, nginx and identity-provider lines in your browser, runs ten detection rules and an exported anomaly model over the result, and shows what fired, what it fired on and what it missed.

Live: **https://ehabmahmoudramadan-crypto.github.io/logsentinel/**

---

## What the live page actually does

Open it and it does the work on load, in the tab:

- **Parses three formats into one shape.** 4,205 lines of `sshd` syslog, nginx combined format and identity-provider JSON become 4,205 events. Two lines in the corpus are deliberately truncated; they are rejected, kept, and listed with the parser's reason rather than dropped.
- **Runs ten windowed rules.** Brute force, password spray, success after a failure burst, impossible travel, injection payloads, path enumeration, bulk download, off-hours privilege change, MFA fatigue. Each rule is a window and a threshold you can read in the Research tab, and each alert keeps the event ids it fired on.
- **Scores every event with the trained model.** The logistic regression is trained in scikit-learn (`ml/train.py`), exported as coefficients (`ml/artifacts/model.json`) and applied by hand in the browser. No server, no inference API.
- **Groups alerts into cases.** Alerts touching the same address or account within 45 minutes become one case with a timeline and the questions the evidence raises.
- **Replays the day.** The replay control walks the corpus at 5, 15 or 40 minutes per second and alerts appear as their events arrive.

There is no server behind the published page. GitHub Pages serves files; everything above is JavaScript over committed data.

## What the repository adds

```
browser (GitHub Pages, static)                docker compose (local)
+--------------------------------+            +-----------------------------------+
| React + TypeScript             |            | api   FastAPI  :8000              |
|  lib/parse.ts    three parsers |            |  /ingest  raw lines -> events     |
|  lib/rules.ts    ten rules     |            |  /alerts  /cases  /events         |
|  lib/features.ts 16 features   |  /api/     |  /reputation/{ip}  /model         |
|  lib/incidents.ts cases        |<---------->| elasticsearch 8  :9200            |
| public/corpus    the day       |            | web   nginx  :8080  this build    |
+--------------------------------+            +-----------------------------------+
        parses, scores, renders                        stores, serves, answers
```

```bash
docker compose up --build      # api :8000 · elasticsearch :9200 · this build :8080
npm install && npm run dev     # the same page against the corpus, hot reloading
npm test                       # 21 front-end tests
python -m pytest backend/tests # 12 backend tests, including the port check below
```

The API keeps events in Elasticsearch when `ELASTIC_URL` is set and in memory otherwise, so `pytest` runs without a cluster. The Elasticsearch query builder (`backend/app/store.py`) is a pure function and is tested as one.

### The Python port is checked against the TypeScript engine

`backend/app/rules.py` is the same ten rules in Python. `backend/tests/test_rules.py` asserts that it produces exactly the alert set the browser engine wrote to `research/engine-alerts.json` — same alert ids, same per-rule counts. If the two drift apart, CI fails. It is the cheapest honest way to keep two implementations of one idea honest.

## Research: do the rules earn their keep?

Everything on the Research tab comes from the committed corpus, the committed rules and the committed model artefacts. `npm run research` recomputes it; CI runs the same command before every deploy, so no number on that page is a stored constant.

**Sample:** 4,205 events over 24 hours, 219 of them planted attack traffic across 8 campaigns, 3,986 background events, 2 unparseable lines. The labels were written by `research/generate_corpus.py` as it wrote the events, before any detector existed.

**Design:** the rules are a single pass. The model is scored with *leave one campaign out* — eight models, each trained on the day minus one campaign, then applied to that campaign and to the whole benign day — so no attack is ever scored by a model that has seen it.

| detector | tp | fp | fn | precision | recall | f1 | campaigns found |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rules | 183 | 3 | 36 | **98.4%** | **83.6%** | 90.4% | 7/8 |
| Model | 91 | 39 | 128 | 70.0% | 41.5% | 52.1% | 6/8 |
| Rules or model | 219 | 48 | 0 | 82.0% | **100%** | 90.1% | 8/8 |

The model row is pooled over eight runs, so a benign event can be counted once per run; it is not comparable to the rule row event for event. The campaign column is the fair comparison, and it is where the interesting part is:

- **C8, low and slow** (one guess every fifteen minutes from five rotating addresses): every rule window is shorter than the gap between attempts, so nothing fires. The model sees the six-hour failure count and catches all 24 events.
- **C3 and C7** (impossible travel, an off-hours role grant): one event each. Invisible to a model that only knows aggregate shapes, obvious to a rule that knows what a 02:38 role change means.
- **C1, SSH brute force**: the rules catch all 90 events; the model catches 12. Its heaviest weight is `ua_scripted`, and SSH traffic has no user agent.

**What would make these numbers wrong** (also on the page):

1. The corpus was written by the same person who wrote the rules. The attacks are shaped like the rules that look for them.
2. 219 positive events is small; one campaign moves the percentages by several points.
3. The model leans on scripted user agents, which every attacker in this corpus used. A real adversary rotating a browser UA would cost it recall it cannot recover.
4. Reputation is a committed, fabricated snapshot. Two attackers are deliberately unlisted and one benign session comes from a listed proxy exit, so reputation is a hint here, not a verdict.

## Layout

```
src/lib/        parse, rules, features, incidents, corpus loading
src/views/      console, events, cases, research
src/components/ the day timeline, severity tags, stats
public/corpus/  the day: three log files, manifest, ground truth, reputation
research/       corpus generator, feature build, evaluation, results
ml/             training script and the exported artefacts
backend/        FastAPI service, Python port of the rules, Elasticsearch adapter
```

## The corpus

`research/generate_corpus.py` writes the day with a fixed seed: 40 people, a Berlin office NAT, home addresses, business-hours traffic, internet background noise, and eight planted campaigns. It also writes the ground truth in the same pass, so labels cannot be back-filled to match whatever a detector found.

The addresses are documentation ranges (RFC 5737) and every entry in `ip-reputation.json` is fabricated. Nothing here scanned, contacted or measured a real host.

MIT licensed. Built by [Ehab Mahmoud](https://github.com/ehabmahmoudramadan-crypto).
