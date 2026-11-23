# CyberSentinel WAF — Project Guide

Everything you need to understand, run, test and present this project, in one place.

**Contents**
1. [Problem statement](#1-problem-statement)
2. [What we built (solution overview)](#2-what-we-built)
3. [How a request is processed (architecture)](#3-how-a-request-is-processed)
4. [Detection in detail: rules and machine learning](#4-detection-in-detail)
5. [What the user interface looks like](#5-the-user-interface)
6. [Folder and file guide](#6-folder-and-file-guide)
7. [Tools and technologies](#7-tools-and-technologies)
8. [How to run it](#8-how-to-run-it)
9. [How it was tested and what the results are](#9-testing-and-evaluation)
10. [Limitations and future work](#10-limitations-and-future-work)
11. [Glossary and FAQ](#11-glossary-and-faq)

---

## 1. Problem statement

Web applications are attacked constantly. The OWASP Top 10 lists injection, cross-site scripting, broken access control,
SSRF and similar flaws as the most common causes of breaches. Fixing every bug in application code is slow and sometimes
impossible (third-party software, legacy code), so organisations put a **Web Application Firewall (WAF)** in front of the app:
a gatekeeper that inspects each HTTP request and blocks the malicious ones.

Classic WAFs rely on **signature rules** (patterns such as `UNION SELECT`). They have two weaknesses:

| Weakness | Example |
|---|---|
| **Evasion** — attackers disguise payloads | double URL-encoding, `UN/**/ION`, mixed case, tabs instead of spaces |
| **Unknown attacks** — no signature exists yet | tampered/malformed requests, new payload styles ("zero-day") |
| **False positives** — rules that are too broad block real users | a customer named *O'Brien*, a review saying *"select a size from the list"* |

**Goal of this project:** build a WAF that combines signature rules with machine learning so that it (a) catches known
attacks reliably and explainably, (b) generalises to unusual or disguised attacks, (c) rarely blocks legitimate users,
(d) is fast enough to sit in front of a real site, and (e) is easy to deploy, observe and test.

The original proposal (see `docs/Project-Presentation.pdf`) promised an AI-powered WAF with 10+ attack types, ML models,
a feedback loop, Docker deployment and a dashboard. This version delivers those goals as a working, tested system.

## 2. What we built

**CyberSentinel WAF** is a *reverse proxy* firewall. Clients talk to the WAF; the WAF forwards only clean requests to your app.

```
   browser / attacker ──►  CyberSentinel gateway :8000  ──►  protected application :9000
                              │ inspect (≈3 ms)
                              ├─ allow → forward, add X-WAF-* headers
                              └─ block → HTTP 403 page with a reference id
                              └─ every decision → dashboard + audit log
```

Main features

* **151 detection rules in 19 categories** — SQL injection, XSS, path traversal/LFI, OS command injection, code injection/RCE,
  SSRF, XXE, template injection, insecure deserialization, NoSQL injection, LDAP/XPath injection, CRLF/header injection,
  server-side includes, Log4Shell/OGNL/Shellshock, prototype pollution, attack tools/scanners, buffer overflow/format strings,
  reconnaissance/info-disclosure, protocol violations.
* **Machine-learning ensemble** — three models trained on the public CSIC-2010 dataset plus synthetic benign traffic.
* **Evasion handling** — repeated URL/HTML/unicode decoding, SQL-comment stripping, case folding, null-byte removal.
* **Explainable decisions** — each decision lists the matched rules, scores and a human-readable reason.
* **Modes** — *Block* (stop attacks) or *Monitor* (log only); sensitivity *Relaxed / Balanced / Strict*; both switchable live.
* **Dashboard + Attack Lab** — live traffic, attack categories, request log, one-click attack scenarios.
* **Self-protection** — field/body size limits, per-IP rate limiting, optional admin token, ReDoS test.
* **Demo shop** — a deliberately vulnerable web shop so you can *see* attacks succeed without the WAF and fail with it.
* **Evaluation suite** — reproducible tests with a self-made attack corpus, a blind hold-out, a public dataset and a live HTTP run.

## 3. How a request is processed

1. **Gateway** (`waf/api.py`) receives the request, reads the raw path/query/body and passes it to a worker thread.
2. **Field extraction** (`waf/request.py`) collects every value the client controls: path, query parameters, form / JSON / XML
   body, and selected headers (User-Agent, Referer, Cookie, `X-*`).
3. **Decoding** — each value is decoded up to 4 layers (URL, HTML entities, `\uXXXX`, `%uXXXX`); null bytes are removed.
   Four "views" are produced (raw, decoded, canonical lower-case, comment-stripped) so disguises do not hide payloads.
4. **Rules** (`waf/rules.py`) — a cheap pre-filter skips harmless values; the remaining ones run against the rule set.
   Each matched rule contributes its weight; weights combine with a noisy-OR.
5. **ML** (`waf/ml.py`, `waf/features.py`, `waf/fastinfer.py`) — the request is turned into text + numeric features and scored
   by the three models.
6. **Fusion** (`waf/engine.py`):
   `score = max(ml, (rule + ml)/2, rule if rule ≥ 0.85)`.
   ML is the base; a strong rule blocks outright; a weak rule can only *raise* the score, so one weak rule never blocks harmless text.
   Requests with no query and no body can be blocked by ML only if it is ≥ 0.85 confident.
7. **Decision** — `score ≥ threshold` (0.65 / 0.50 / 0.35 for Relaxed / Balanced / Strict) → *block*.
   In Block mode the client gets a 403 page; in Monitor mode the request is forwarded but flagged.
8. **Recording** (`waf/store.py`) — event ring buffer for the dashboard + `data/events.jsonl` audit log of blocked requests.

Diagram and design rationale: [`ARCHITECTURE.md`](ARCHITECTURE.md).

## 4. Detection in detail

### 4.1 Signature rules
Each rule has an id, category, weight (0–1), regex, the views it runs on, and an optional location scope (e.g. only the
User-Agent header). Example: `sqli-union` (weight 0.95) matches `UNION [ALL] SELECT`; `trav-dotdot-2` matches repeated `../`.
Weak rules (e.g. "SELECT … FROM", weight 0.45) only matter in combination with other evidence.

### 4.2 ML models

| Model | What it sees | Why |
|---|---|---|
| TF-IDF character 2–5-grams + **logistic regression** | decoded request text, URL path reduced to its *shape* (`/seg/seg`) | learns lexical attack patterns |
| **Gradient boosting** (HistGradientBoosting) | 60 lexical features (length, entropy, special-character counts, encoding layers, …) + the rule engine's per-category scores | learns how trustworthy each rule is |
| **Isolation forest** | the 60 lexical features, trained on *benign* traffic only | novelty score for never-seen attack styles |

Training data: CSIC-2010 (36 000 valid + 25 065 anomalous HTTP requests, split so train/test never overlap) plus 17 200 synthetic
*benign* requests so the models learn what normal traffic of many different sites looks like.
`waf/fastinfer.py` re-implements tree prediction in plain Python (0.3 ms vs 10–20 ms for scikit-learn's per-call overhead) and is
tested to match scikit-learn exactly.

### 4.3 Why hybrid?

| | Rules | ML |
|---|---|---|
| Known attacks | excellent, explainable | only what it was trained on |
| Malformed / tampered requests | blind | strong |
| Harmless text that looks scary | false positives | learns context |

## 5. The user interface

Open **http://127.0.0.1:8000/__waf/** after `python -m waf up`. It is a single dark-themed page that refreshes every 1.5 s.

![Dashboard](img/dashboard.jpg)

| Area | What it shows |
|---|---|
| **Header** | logo, status pill (*Protecting* / *Monitor only*), rule count and ML status; **Mode** buttons (Block / Monitor), **Sensitivity** buttons (Relaxed / Balanced / Strict), **Clear** |
| **KPI cards** | total requests, blocked, allowed, attack rate, average inspection latency (+ p95) |
| **Traffic chart** | last 6 minutes in 5-second bars: green = allowed, red = blocked/detected |
| **Attack categories** | horizontal bars of detected attack types (e.g. SQL Injection 13, Log4Shell 8, SSRF 8, …) |
| **Live requests** | table of recent requests: time, client IP, method + URL, verdict badge (ALLOWED / BLOCKED / DETECTED), attack type, score, milliseconds. Filter All / Attacks / Clean. **Click a row** for a detail pop-up with score meters and the matched rules |
| **Attack Lab** | choose one of 16 scenarios (normal search, SQLi login bypass, UNION theft, obfuscated SQLi, XSS, double-encoded XSS, path traversal, command injection, SSRF, template injection, XXE, NoSQL, Log4Shell, anomaly …) or type your own request. **Analyze** = dry-run verdict; **Send through gateway** = a real request to the demo shop |

### Attack Lab result card

![Attack Lab](img/attack-lab.jpg)

The card shows the verdict (⛔ Malicious / ✅ Clean) and category, inspection time, meters for the **final score** (with the decision
threshold marked), **signature rules**, **ML ensemble** and **anomaly** score, a plain-English reason, and chips for each matched rule
(rule id, description, where it matched, weight).

### Block page
When a request is blocked, the user sees a dark page "Request blocked by CyberSentinel WAF" with the attack type, a reference id
and the score (HTTP 403, header `X-WAF-Action: blocked`).

### Demo experience (good for presentations)
1. Open `:9000` (unprotected shop) and `:8000` (same shop behind the WAF).
2. In the dashboard, Attack Lab → *SQL injection – UNION data theft* → **Send through gateway** → blocked (403).
3. Click **Monitor**, send again → the shop leaks its user table (`EXPLOITED:sqli_union`). Switch back to **Block**.

## 6. Folder and file guide

```
web-application-firewall/
├── README.md                  short intro + quick start
├── requirements.txt           Python dependencies
├── pytest.ini                 test configuration
├── Dockerfile, docker-compose.yml, .dockerignore   container setup (shop + WAF)
├── models/
│   ├── waf_model.joblib       trained ML models (≈6 MB)
│   └── model_meta.json        training info (samples, time)
├── data/
│   └── csic2010/              public CSIC-2010 dataset (3 text files, ≈60 MB)
├── waf/                       THE PRODUCT
│   ├── __main__.py            command line: train / serve / demo / up / eval / check
│   ├── api.py                 reverse-proxy gateway + control API + block page
│   ├── engine.py              fuses rules + ML into allow/block, builds explanations
│   ├── rules.py               151 signature rules, decoding views, scoring
│   ├── request.py             Request model, field extraction, multi-layer decoding, CSIC parser
│   ├── features.py            text + numeric feature extraction for ML
│   ├── ml.py                  the three ML models: training, prediction, save/load
│   ├── fastinfer.py           fast single-request tree inference
│   ├── train.py               training pipeline (CSIC + synthetic benign)
│   ├── synth.py               synthetic benign traffic generator
│   ├── dataset.py             CSIC train/test split
│   ├── store.py               event store, statistics, rate limiter
│   └── static/index.html      the dashboard (self-contained, works offline)
├── demo_app/
│   ├── app.py                 vulnerable demo shop (real SQLi/path traversal; simulated shell/SSRF/XXE)
│   ├── public/ secret.txt     files served / targeted by the traversal demo
├── evaluation/
│   ├── corpus.py              self-made corpus: ~970 attacks (classic/evasive/novel) + ~2 080 benign
│   ├── blind.py               blind hold-out written after the WAF was frozen
│   ├── run_eval.py            runs all evaluations, draws charts, writes the report
│   └── results/               REPORT.md, results.json, predictions.csv, fig1–fig4 PNG charts
├── tests/                     105 pytest tests (see §9)
└── docs/
    ├── PROJECT_GUIDE.md       this file
    ├── ARCHITECTURE.md        design notes
    ├── img/                   screenshots used above
    └── Project-Presentation.pdf   original proposal slides
```

## 7. Tools and technologies

| Area | Tool | Used for |
|---|---|---|
| Language | Python 3.12 | everything |
| Web framework | **FastAPI** + **Uvicorn** | gateway, control API, demo shop |
| HTTP client | **httpx** | forwarding allowed requests to the upstream app |
| ML | **scikit-learn** (TfidfVectorizer, LogisticRegression, HistGradientBoostingClassifier, IsolationForest), **NumPy**, **SciPy**, **joblib** | detection models, persistence |
| Data | **CSIC-2010** HTTP dataset | training and hold-out evaluation |
| Reports | **matplotlib** | charts in the evaluation report |
| Testing | **pytest**, FastAPI TestClient, httpx MockTransport | unit, ML-equivalence and gateway tests |
| Frontend | plain HTML/CSS/JS + canvas | dashboard (no framework, no CDN) |
| Deployment | **Docker**, docker-compose | optional containers (written, not run here) |
| Version control | **Git** | branch `feature/complete-waf` |

Dropped from the first version: TensorFlow, nginx, Redis, cron, pyshark/tshark — the new design is faster, simpler to install and
does not need a GPU.

## 8. How to run it

**Requirements:** Python 3.10+ (developed on 3.12), about 1 GB of disk, no GPU.

```powershell
cd web-application-firewall
pip install -r requirements.txt
python -m waf up
```

`up` trains the model first only if `models/waf_model.joblib` is missing or incompatible (≈2 minutes), then starts the demo shop
(`:9000`) and the WAF (`:8000`) and opens the dashboard. Press Ctrl+C to stop.

| Command | Purpose |
|---|---|
| `python -m waf up` | demo shop + WAF + dashboard |
| `python -m waf serve --upstream http://localhost:3000 --workers 4` | protect your own app |
| `python -m waf demo` | only the vulnerable demo shop |
| `python -m waf check "/search?q=' OR 1=1--"` | inspect one URL (add `--method POST --body ...`) |
| `python -m waf train` | retrain the models |
| `python -m waf eval` (`--quick` for a fast partial run) | full evaluation → `evaluation/results/` |
| `python -m pytest` | run the test suite |
| `docker compose up --build` | containers (shop + WAF) |

**Configuration (environment variables):**
`WAF_UPSTREAM` (default `http://127.0.0.1:9000`), `WAF_MODE` (`block`|`monitor`), `WAF_PARANOIA` (1–3),
`WAF_RATE_LIMIT` (requests/min/IP, 0 = off), `WAF_ADMIN_TOKEN` (protects config/clear endpoints; send header `X-Admin-Token`),
`WAF_TRUST_PROXY=1` (trust `X-Forwarded-For`).

**Control API** (all under `/__waf/api/`): `GET health`, `stats`, `events`, `rules`, `config`; `POST inspect` (dry-run),
`config`, `events/clear`. Interactive docs at `/__waf/docs`.

**Troubleshooting**
* *Port in use* — stop other programs on 8000/9000 (or pass `--port` to `serve`).
* *Model could not be loaded* — it is retrained automatically; or run `python -m waf train`.
* *Dashboard shows "Unreachable"* — the WAF process stopped; restart `python -m waf up`.

## 9. Testing and evaluation

### 9.1 Automated tests — `python -m pytest` (105 tests, ≈35 s)

| File | What it checks |
|---|---|
| `tests/test_request.py` | multi-layer decoding, `+` handling, canonicalisation, field extraction (form/JSON/XML/headers), safe URL splitting, CSIC parser |
| `tests/test_rules.py` | 31 attack URLs across all categories are detected; 19 benign URLs are not; body/header attacks; rule catalogue sanity; each rule counts once; ReDoS guard on hostile input |
| `tests/test_engine.py` | fusion properties, attacks blocked / normal allowed, monitor mode, sensitivity levels, JSON-serialisable explanations, latency budget, malformed input never crashes, no-data guard |
| `tests/test_ml.py` | fast inference equals scikit-learn to 1e-9, valid probabilities, model separates classes on CSIC hold-out, save/load round trip |
| `tests/test_api.py` | proxying, 403 on attacks (URL, form, JSON, header), upstream never sees blocked requests, header/body forwarding, repeated `Set-Cookie`, 502 on upstream failure, monitor mode, stats/events API, dry-run inspect, validation, runtime config, admin token, rate limit, 413 on huge bodies |

### 9.2 Evaluation — `python -m waf eval` → `evaluation/results/REPORT.md`

| Part | Data | Purpose |
|---|---|---|
| A | CSIC-2010 hold-out (12 533 attacks, 36 000 valid) | independent public benchmark |
| B | Self-made corpus (968 attacks: *classic*, *evasive*, *novel*; 2 078 benign incl. 98 "hard" look-alikes) | breadth per category. Rules were tuned here → optimistic |
| C | **Blind hold-out** (156 attacks, 114 benign) written *after* freezing the WAF | honest generalisation |
| D | **Live end-to-end**: 3 316 real HTTP requests sent to the vulnerable shop directly and through the WAF | does blocking actually prevent exploitation? |
| E | Latency and throughput | performance |

### 9.3 Results (from the latest run)

| Test | Result |
|---|---|
| Blind hold-out | **95.5 % recall, 0 % false positives** (F1 97.7 %) |
| Live end-to-end | **99.3 % of attacks blocked**; 295 attacks that really exploited the unprotected shop → **0 succeeded through the WAF**; 0.09 % of benign requests blocked |
| Self-made corpus | F1 99.85 %, false-positive rate 0.10 % (optimistic) |
| CSIC-2010, requests carrying data | precision 97.1 %, recall 98.8 %, F1 98.0 %, ROC-AUC 0.999 |
| CSIC-2010, all requests | F1 88.6 % — 22 % of its "attacks" are parameterless (random file names, `GET /`) and cannot be detected by inspecting payloads |
| Speed | inspection p50 3.2 ms; +7 ms end-to-end; ≈130 requests/s per worker (use `--workers`) |

Charts: `fig1_csic.png` (ROC and threshold sweep), `fig2_categories.png` (detection per category), `fig3_tiers.png`
(classic/evasive/novel/blind), `fig4_latency.png`.

### 9.4 Problems found by testing (and fixed)
* A first model used the *number of headers* as a feature → 12 % of real browser traffic was blocked while offline tests looked fine.
  Found only by the live HTTP test; the feature was removed.
* Benign page views (`GET /`) were flagged because CSIC labels some as attacks → parameterless benign data up-weighted, plus a guard
  for requests with no data.
* The async HTTP client was ~5× slower than a synchronous one on Windows → the gateway now handles requests in worker threads.
* Over-broad rules (e.g. any `select … from`, `c:\`, `../images/…`) caused false positives → weights lowered / patterns tightened.

## 10. Limitations and future work

* ML attack knowledge comes from one 2010 dataset; other attack types rely on rules, which a determined attacker can study and evade.
* Not a replacement for production WAFs (ModSecurity + OWASP CRS, cloud WAFs).
* Responses are not inspected; WebSocket traffic is not proxied; events live in memory (blocked ones also go to `data/events.jsonl`).
* Known blind-set misses: short path probes (`/var/log/auth.log`), parenthesised tautologies (`1)) OR ((1=1`), exotic template polyglots;
  known false positive: text pasting `http://localhost:…`.
* Ideas: false-positive feedback button feeding retraining, custom user rules in the UI, TLS termination, response filtering,
  more training data (e.g. CIC-IDS-2017 web attacks), multi-worker shared statistics (Redis).

## 11. Glossary and FAQ

| Term | Meaning |
|---|---|
| WAF | Web Application Firewall — filters HTTP traffic to a web app |
| Reverse proxy | server that receives client requests and forwards them to the real app |
| SQLi / XSS / SSRF / XXE / SSTI | injection-style attacks (SQL, script, server-side request forgery, XML external entity, template injection) |
| Signature rule | pattern that recognises a known attack |
| False positive / negative | harmless request blocked / attack let through |
| Precision / recall / F1 | share of blocks that were right / share of attacks caught / their harmonic mean |
| ROC-AUC | how well a score ranks attacks above benign requests (1.0 = perfect) |
| Paranoia / sensitivity | how low the blocking threshold is (Strict blocks more, risks more false positives) |
| Monitor mode | detect and log only, never block — safe for first deployment |
| Zero-day | an attack no signature exists for yet |

**Why not just use rules?** They miss disguised and unknown attacks and cannot learn what normal traffic looks like.
**Why not just ML?** It is a black box, needs training data per attack type and is less predictable; rules give explanations and
cover attack families the dataset lacks.
**Is the demo shop safe?** It binds to `127.0.0.1` only and is vulnerable on purpose — never expose it to a network.
**Where do I see why something was blocked?** Dashboard → click the row, or the `matches` and `reasons` fields of `/__waf/api/inspect`.
