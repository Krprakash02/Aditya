# CyberShield: predictive cash-withdrawal intelligence

A predictive analytics framework for cybercrime complaints. For every complaint arriving
from the National Cybercrime Reporting Portal it forecasts **where (district and cash point)
and when the stolen money is likely to be withdrawn**. It then routes that intelligence, in
real time, to the law-enforcement agencies and banks who can intercept it.

> **Data notice.** This repository contains no real complaint data. A synthetic generator
> (`cybershield/data/synthetic.py`) simulates fraud syndicates, mule accounts, shared
> devices, migration and cash-outs so that the full pipeline can be built, evaluated and
> demonstrated. Every number below is measured on that synthetic data. Retrain on NCRP /
> CFCFRMS history before any operational use.

![Risk heatmap](docs/img/heatmap.png)

## What it delivers

| Deliverable | What you get |
|---|---|
| **a. Predictive analytics engine** | Leakage-safe point-in-time feature store. A gradient-boosted **location ranker** (46 districts → top cash points) with calibrated probabilities and plain-language evidence. A **cash-out timing** model (p50 / p90 window). A **next-24h hotspot forecaster**. **Mule-network detection** (weighted identifier graph), **pre-emptive flags** for unreported linked accounts, and **surge detection**. |
| **b. Risk heatmap dashboard** | GIS heatmap of predicted (next 24h) or observed cash-outs, with filters for crime category, state, district and period. Drill-down per district shows hour-of-day profile, daily trend, categories, top ATMs / BC points, alerts and latest cash-outs. |
| **c. Law-enforcement interface** | Role- and jurisdiction-scoped access for I4C, state cyber cells, district investigators and bank nodal officers. Alert triage, intelligence reports, cases with notes, and evidence upload with SHA-256 chain of custody and tamper detection. A hash-chained audit trail covers everything. |
| **d. Alert & notification system** | Severity rules, deduplication, and routing by jurisdiction. Delivery over SMS, e-mail, HMAC-signed **API webhooks** and live **dashboard push (SSE)**, with retries and an auditable outbox. A **feedback loop** scores every alert against the cash-out the bank actually reports. |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design, the modelling choices and the
path to national scale.

## Quick start

```bash
pip install -r requirements.txt
```

```bash
python -m cybershield bootstrap        # ~90 s: synthesise 180 days, train, evaluate, seed DB
```

```bash
python -m cybershield serve --demo-stream   # http://127.0.0.1:8000
```

Use `python -m cybershield bootstrap --small` for a ~30 s demo dataset. `serve` will also
bootstrap automatically on first start.

**Demo accounts** (password `Demo@2026`, set `CYBERSHIELD_DEMO_PASSWORD` to change):

| User | Role | Sees |
|---|---|---|
| `admin` | I4C national coordinator | everything, notifications outbox, audit, demo controls |
| `jh.cyber`, `rj.cyber`, `hr.cyber`, `dl.cyber` | State cyber cell | alerts targeting their state |
| `jamtara.io`, `deoghar.io`, `bharatpur.io`, `nuh.io` | District investigator | alerts targeting their district |
| `bk01.nodal` … `bk12.nodal` | Bank nodal officer | forecasts and mule flags for their bank's accounts |

Machine API keys (NCRP ingest, a bank feed) are written to `var/demo_credentials.json`.
API docs are at `/api/docs`.

With `--demo-stream` (or the toggle on *Notifications & audit*), synthetic complaints arrive
every 20 s. Their cash-outs come back through the simulated bank feed on a compressed clock,
so you can watch alerts appear, toasts fire and feedback land in real time.

## Using the API

```bash
KEY=$(python -c "import json;print(json.load(open('var/demo_credentials.json'))['api_keys']['ncrp_ingest'])")
```

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/complaints -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{"victim_district":"DL-NDL","category":"INVESTMENT_SCAM","amount":650000,"payment_mode":"IMPS","beneficiary_account":"BK03123400001111","beneficiary_bank":"BK03","beneficiary_branch_district":"JH-RAN","beneficiary_devices":["DV-5F1A0C22"]}'
```

The response contains the ranked districts with probabilities, the evidence behind each,
likely cash points, the timing window, and the alert that was raised and dispatched.

A bank reports the actual cash-out, which closes the loop:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/withdrawals -H "X-API-Key: $BANK_KEY" -H "Content-Type: application/json" -d '{"complaint_id":"NC-…","point_id":"JH-JAM-A001","amount":20000}'
```

Main endpoints: `POST /api/v1/complaints`, `POST /api/v1/predict` (what-if),
`POST /api/v1/withdrawals`, `GET /api/v1/risk/heatmap`, `GET /api/v1/risk/districts/{code}`,
`GET /api/v1/alerts` (+ `/stream` SSE, `/{id}/report`), `/api/v1/cases/*`,
`/api/v1/network/*`, `GET /api/v1/model/metrics`.

## Results (synthetic benchmark, strict 30-day temporal holdout)

36,069 complaints and 45,773 cash-outs over 180 days, 40 syndicates.

**Where will the cash come out?** 5,945 holdout complaints with an observed cash-out.

| Method | Top-1 | Top-3 | Top-5 | MRR |
|---|---|---|---|---|
| **CyberShield ranker** | **71.6%** | **93.0%** | **93.9%** | **0.744** |
| Transparent network heuristic | 70.5% | 86.9% | 88.6% | 0.717 |
| Bank's historical cash-out districts | 15.8% | 40.8% | 57.9% | 0.310 |
| National "top hotspots" list | 14.9% | 39.8% | 56.4% | 0.301 |

* **53% of complaints are actionable**: the first cash-out happens *after* the complaint is
  filed. On those, top-3 accuracy is 92.9%.
* **New mule accounts** (no history of their own, linked only through devices/phones; 25% of
  complaints) reach 91.8% top-3. This is why the engine models the network rather than
  memorising accounts.
* **Calibration**: mean top-1 probability 56% vs 63% observed (ECE 0.072). The model is
  slightly under-confident, which is the safer direction for alerting.
* **Timing**: the p90 window contains 89.7% of actual cash-outs. Median error is 5.8 h vs
  6.0 h for a constant baseline; the interval is the useful part, not the point estimate.
* **Hotspot forecast** (district/day): MAE 2.06 vs 2.07 for a 7-day average, so it is on par
  with the baseline, not better. Aggregate cash-out volume is dominated by inertia. The
  dashboard's risk index therefore adds *live exposure* (the calibrated location
  distributions of open complaints), which is where the complaint-level ranker's accuracy
  enters.
* **Mule networks**: 42 networks at 99% purity (39 of 40 syndicates recovered).
  Pre-emptive flags for unreported accounts reach precision@100 = 100% and 98.0% recall.
  The synthetic world is cleaner than reality here, so expect lower precision on real data.
* **Latency**: 5.5 ms median per prediction (p95 7.4 ms) on one CPU thread.

The *Model performance* page shows these numbers live, alongside the hit rate from bank
feedback on real alerts.

## How it works (one paragraph)

Fraud syndicates cash out near where they operate, through mule accounts that are opened
anywhere and burned fast. Those mule accounts share **device fingerprints and phone
numbers**. The engine keeps time-decayed counts of past cash-out districts per account,
device, phone, bank and crime category. The counts are updated only when a bank reports a
cash-out, and they are read at the moment a complaint is filed. A gradient-boosted ranker
scores every district from those counts, plus distances and complaint attributes.
Replaying history through the same store produces training data with no look-ahead
leakage. The deployed system keeps learning from each bank report.

## Security

Sessions use JWTs and machine integrations use hashed API keys. Access is controlled by
role **and jurisdiction, enforced in SQL**; out-of-scope records return 404. Login is
throttled. SMS carries masked account numbers only. Evidence is stored content-addressed with
SHA-256 and a chain-of-custody log. The audit log is hash-chained, so editing or deleting a
row is detectable. The dashboard runs under a strict CSP: all JS is vendored with no CDN
calls, and server data is never inserted with `innerHTML`. Event streams use short-lived,
purpose-bound tokens.

## Configuration

All settings are environment variables prefixed `CYBERSHIELD_` (see `cybershield/config.py`).

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | JWT signing key (**set this**; otherwise a random one is used per start) |
| `DATA_DIR` | database, models, evidence (default `./var`) |
| `SMS_GATEWAY_URL`, `SMS_GATEWAY_KEY` | JSON SMS gateway; otherwise SMS goes to the outbox |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_SENDER` | e-mail delivery |
| `WEBHOOKS_ENABLED` | POST signed webhooks to configured bank / control-room endpoints |
| `TILE_URL` | map tiles (use a self-hosted tile server on government networks) |
| `ALERT_DEDUP_HOURS`, `DEMO_STREAM`, `SYNTH_*` | alert merging window, demo stream, synthetic data size |

## Project layout

```
cybershield/
  data/synthetic.py      synthetic fraud world (syndicates, mules, devices, cash-outs)
  engine/                features.py · training.py · hotspot.py · patterns.py · service.py · registry.py
  alerts/                rules.py (severity, dedup keys) · service.py (routing, delivery, SSE) · channels.py
  api/app.py             FastAPI: auth, ingestion, risk/GIS, alerts, cases/evidence, network, admin
  intel.py               live workflow: ingest → predict → alert; bank feedback; scans; demo stream
  cases.py, reports.py   cases, evidence chain of custody, printable intelligence reports
  security.py            passwords, JWT, scoping, masking, hash-chained audit log
  bootstrap.py           synthesise → train → evaluate → persist → seed
web/                     dashboard (vanilla JS, Leaflet + leaflet.heat + Chart.js vendored)
tests/                   pytest suite (engine invariants, leakage, RBAC, end-to-end flows, tampering)
docs/ARCHITECTURE.md
```

## Tests

```bash
pip install -r requirements-dev.txt
```

```bash
python -m pytest
```

The suite (29 tests, about 40 s) bootstraps a small synthetic world and covers:
- generator invariants and point-in-time features;
- network clustering not chaining through a single bridging account;
- models beating baselines;
- authentication, throttling and token purposes;
- jurisdiction scoping and role restrictions;
- the full ingest → alert → delivery → dedup → bank-feedback loop;
- evidence tamper detection and audit-chain tamper detection;
- HTML escaping in reports.

## Limitations and next steps

* Everything is validated on simulated data. The first real-data step is to replay NCRP +
  CFCFRMS history through `HistoryStore` and compare against the same baselines.
* The 46-district gazetteer and generated cash points stand in for the LGD district master
  and the banks' ATM / BC-point registry.
* The single-node stack (SQLite, in-process broker) is deliberate for the prototype; the
  production mapping (PostGIS, Redis/Kafka, SMS gateway) is in the architecture doc.
* Predictions are decision support for trained officers, not grounds for action on their
  own. Every alert carries its evidence, and the feedback loop exists to keep it honest.
