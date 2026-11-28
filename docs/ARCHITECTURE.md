# CyberShield architecture

## 1. The problem, restated

Money stolen in a cyber-fraud is usually turned into cash within hours: victim → mule
account(s) → ATM / AEPS micro-ATM / branch counter. Once the cash is out, recovery
practically stops. By the time a complaint reaches the National Cybercrime Reporting Portal
(NCRP), the question that matters operationally is not *"who is the fraudster"* but
**"where and when will this money be withdrawn, so a bank can hold it or a team can be there?"**

CyberShield answers that question per complaint and in aggregate, and pushes the answer
to the people who can act on it.

## 2. Why the location is predictable

Fraud is run by syndicates that cash out close to where they operate, while the mule accounts
that receive victim money are opened all over the country and burned quickly. The two
observable facts that make the cash-out location predictable are:

1. **Where cash came out before**, for this account and for every account that shares a
   device fingerprint or phone number with it (the mule network).
2. **That networks move** - so history has to be recency-weighted, not a static hotspot list.

A brand-new account has no history of its own, but it is usually opened on a handset that
earlier mules used. The engine therefore generalises through the network graph, not through
memorised account numbers.

## 3. Components

```mermaid
flowchart LR
  subgraph Sources
    NCRP[NCRP complaints<br/>~8,000/day]
    CFC[CFCFRMS / banks<br/>KYC, device bindings,<br/>cash-out reports]
  end
  subgraph Engine["Predictive analytics engine"]
    FS[(Point-in-time<br/>feature store)]
    RK[Location ranker<br/>GBDT + temperature calibration]
    LAG[Cash-out timing<br/>quantile GBDT p50/p90]
    HS[Hotspot forecaster<br/>district x day Poisson GBDT]
    PD[Pattern detection<br/>mule networks, pre-emptive flags,<br/>surge z-scores]
  end
  subgraph Act["Action layer"]
    AL[Alert rules<br/>severity, dedup, routing]
    CH[Channels: SMS, e-mail,<br/>signed webhooks, dashboard SSE]
    UI[GIS risk dashboard +<br/>LEA interface]
    CS[Cases, evidence,<br/>chain of custody]
  end
  NCRP -->|POST /api/v1/complaints| RK
  CFC -->|registry| FS
  CFC -->|POST /api/v1/withdrawals| FS
  FS --> RK & LAG & HS & PD
  RK & LAG --> AL
  HS & PD --> AL
  AL --> CH --> UI
  UI --> CS
  CFC -.->|feedback: actual cash-out| AL
```

| Deliverable (problem statement) | Implementation |
|---|---|
| a. Predictive analytics engine | `cybershield/engine/` - `features.py`, `training.py`, `hotspot.py`, `patterns.py`, `service.py` |
| b. Risk heatmap dashboard | `web/` (Leaflet + heat layer, drill-down by time / location / category), `/api/v1/risk/*` |
| c. Law-enforcement interface | `web/` alerts, cases & evidence, reports; `cybershield/cases.py`, `reports.py`, `security.py` |
| d. Alert & notification system | `cybershield/alerts/` - rules, routing, SMS / e-mail / webhook / SSE channels, outbox |

## 4. Predictive engine in detail

### 4.1 Point-in-time feature store (`engine/features.py`)
`HistoryStore` keeps exponentially-decayed (21-day time constant) counts of cash-out districts
keyed by **account, device, phone, bank, crime category**, plus a 7-day national prior. It is
updated only when a cash-out becomes *known* (bank reports it against a complaint), and read at
complaint filing time.

Training replays all events chronologically through the same object, so a training example
sees exactly what the live system would have seen. This prevents the most common failure of
crime-prediction prototypes: leaking the future into features. After deployment the same store
keeps learning online from every bank report.

Per complaint the store emits a 46 x 18 matrix (one row per candidate district): network /
account / phone / bank / category / national shares and volumes, home-branch flag, distances
(branch, victim, network centre), amount, payment mode, reporting delay, hour of fraud.

### 4.2 Location ranker (`engine/training.py`)
Pointwise learning-to-rank with `HistGradientBoostingClassifier` on (complaint, district)
pairs - all positives plus hard negatives (highest heuristic prior) and random negatives.
Negative sampling distorts the probability scale, so a power-temperature is fitted on the
earlier half of the holdout and evaluated on the later half (expected calibration error is
reported). Each prediction carries human-readable **drivers** ("63% of cash-outs by the
linked device network happened here") so an officer can judge it, and the top cash points
inside each district.

### 4.3 Cash-out timing
Two quantile GBDTs (p50, p90) on log-hours from fraud to first cash-out, using the
network's historical lag. The window status is `IMMINENT` (median within 6h of filing),
`OPEN`, or `LIKELY_PASSED` (the 90% bound is already behind us - switch from interception to
trail tracing). Severity is downgraded for `LIKELY_PASSED` so field teams aren't sent to a
cash-out that has already happened.

### 4.4 Hotspot forecaster (`engine/hotspot.py`)
District x day panel, Poisson GBDT on lags 1-7, 7/28-day means, weekday, national share and
an **exposure** term (sum of location priors of complaints filed in the last two days). The
dashboard's risk index combines this forecast with *live* exposure: the calibrated location
distribution of every open complaint in the last 48h whose cash-out has not been observed,
also weighted by amount ("₹ at risk").

### 4.5 Pattern detection (`engine/patterns.py`)
* **Mule networks**: identifiers (devices, phones) are linked by the number of distinct accounts
  that use both; only edges confirmed by ≥2 accounts merge. Plain union-find over shared
  identifiers chains everything into one giant component as soon as one handset is shared
  across syndicates; the weighted threshold keeps networks separate (99% purity on the
  synthetic benchmark). Networks with ≥2x complaint velocity are flagged *emerging*.
* **Pre-emptive mule flags**: accounts not yet in any complaint but device- or phone-linked
  to reported mules are scored and sent to their bank (`MULE_NETWORK` alert), so monitoring
  can start before victim money lands.
* **Surges**: Poisson z-score of the last 24h of cash-outs against the 28-day baseline.

## 5. Alerting (`cybershield/alerts/`)

| Alert type | Trigger | Primary audience |
|---|---|---|
| `WITHDRAWAL_FORECAST` | every ingested complaint | beneficiary bank, LEAs of predicted districts/states, I4C if critical |
| `HOTSPOT_RISK` | hourly scan: district risk High/Critical | state + district LEA |
| `SURGE` | hourly scan: z ≥ 3 and ≥ 5 cash-outs in 24h | district + state LEA, I4C |
| `MULE_NETWORK` | hourly scan: linked unreported accounts | the account-holding bank |

* **Severity** is policy, not model output (`alerts/rules.py`), so I4C can tune volume
  without retraining.
* **Deduplication**: complaints against the same account predicted to the same district
  within 6h merge into one alert (combined amount, escalation re-notifies).
* **Routing** by role and jurisdiction; channels by severity (critical → SMS + e-mail;
  medium → e-mail; low → dashboard only). Bank and state control-room systems receive
  HMAC-SHA256-signed webhooks with a timestamp header (replay protection).
* **Delivery** runs on a worker pool with retries; every attempt is persisted. Without
  configured gateways every channel writes to an auditable outbox, so the system runs
  air-gapped.
* **Feedback loop**: when a bank reports the actual cash-out, it is matched to the alert
  (predicted rank, whether the exact cash point was predicted, before/after the alert). This
  is the live accuracy metric on the Model page and the online-learning signal.

## 6. Security model

* **AuthN**: PBKDF2-SHA256 (240k rounds) passwords, HS256 JWT (8h), login throttling
  (5 failures → 15 min lock). Machine integrations use hashed API keys.
* **AuthZ**: roles `i4c_admin`, `state_officer`, `district_officer`, `bank_officer`,
  `ingest_service`, and **jurisdiction scoping in SQL** - a district officer can only ever
  query alerts targeting their district; out-of-scope IDs return 404 (no existence leak).
  Bank officers see only their bank's forecast/mule alerts and never victim location.
* **Least data**: SMS carries masked account numbers only; phones/devices are expected as salted
  hashes; aggregated risk maps are visible nationally but record-level data is scoped.
* **Evidence**: content-addressed storage (SHA-256 file names, read-only), chain-of-custody
  log on every upload / download / verification, tamper detection.
* **Audit**: every sensitive read and write is logged in a hash-chained table; editing or
  deleting any row breaks `/api/v1/admin/audit/verify`.
* **Web**: strict CSP (`script-src 'self'`, all JS vendored - no CDN at runtime), no
  `innerHTML` with server data, `X-Frame-Options: DENY`, `no-store` on API responses,
  SSE authenticated with 5-minute purpose-bound stream tokens (session JWT never in URLs).

## 7. Scaling to national volume

Measured on the prototype (180-day synthetic history, one CPU thread), a prediction takes
5.5 ms median / 7.4 ms p95 (one GBDT call over 46 candidate rows plus lookups), and the
national district-risk computation 4 ms. The server pins `OMP_NUM_THREADS=1`: OpenMP
parallelism over 46 rows only adds contention between concurrent requests. At 8,000 complaints/day (≈0.1/s average, peaks maybe
50x) a single process has two orders of magnitude of headroom. The path to production:

| Prototype | Production |
|---|---|
| SQLite | PostgreSQL + PostGIS (schema is plain SQL) |
| in-process `HistoryStore` | Redis / feature store keyed the same way; rebuildable from the event log |
| in-process SSE broker | Redis pub/sub or Kafka topic per jurisdiction |
| outbox / thread pool | message queue + DLT-registered SMS gateway, NIC SMTP relay |
| 46-district gazetteer | full LGD district master + bank ATM/BC registry (lat/lon) |
| synthetic world | NCRP + CFCFRMS history; retrain nightly, monitor live hit rate for drift |
| OSM public tiles | self-hosted tile server for government networks (`CYBERSHIELD_TILE_URL`) |
