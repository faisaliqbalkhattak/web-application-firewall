# Architecture

```
            client                                                    protected application
              │                                                               ▲
              ▼                                                               │ allowed
   ┌───────────────────────── CyberSentinel gateway (FastAPI, waf/api.py) ────────────────────┐
   │  rate limit ─► parse request ─► INSPECT ─► decision ─► block page (403) │ forward (httpx) │
   └──────────────────────────────────┬────────────────────────────────────────────────────────┘
                                      │
              ┌───────────────────────▼──────────────────────────┐
              │ Engine (waf/engine.py)                           │
              │                                                  │
              │  1  fields   every client-controlled value:      │
              │              path, query, form/JSON/XML body,    │
              │              UA / Referer / Cookie / X-* headers │
              │  2  decode   up to 4 layers of URL / HTML /      │
              │              \uXXXX / %uXXXX escapes, null bytes │
              │  3  rules    151 signatures, 19 categories       │   waf/rules.py
              │              (4 views: raw, decoded, canonical,  │
              │               comment-stripped)                  │
              │  4  ML       n-gram LR  +  gradient boosting     │   waf/ml.py
              │              + isolation-forest novelty score    │   waf/fastinfer.py
              │  5  fuse     score = max(ml, avg(rule, ml),      │
              │                        rule if rule ≥ 0.85)      │
              │  6  decide   score ≥ threshold (paranoia 1/2/3)  │
              └───────────────────────┬──────────────────────────┘
                                      ▼
                    EventStore (ring buffer + JSONL audit log) ─► dashboard / API (/__waf/…)
```

## Why hybrid?

| | Signature rules | ML ensemble |
|---|---|---|
| Known attack families (SQLi, XSS, SSRF, Log4Shell, …) | Excellent, explainable, no training data needed | Good only for what the training data contained |
| Malformed / tampered requests with no signature (CSIC "anomalous" class) | Blind | Strong |
| Harmless text that merely *looks* dangerous | Prone to false positives | Learns context from benign data |
| Latency | ~0.5 ms | ~2 ms |

The fusion rule lets ML be the base probability, lets a **strong** rule (≥ 0.85) block on its own, and lets a **weak** rule
only *raise* the score (it is averaged with the ML score, so a lone weak rule can never block benign prose).

**Requests with no client data.** A request with no query string and no body (`GET /`, `/static/app.js`, `/favicon.ico`) has
nothing to inject into. CSIC-2010 labels ~22 % of its "attacks" this way (random file names, `GET /`), which taught early model
versions to flag ordinary page views. Two guards fix that: the synthetic parameterless benign pages are up-weighted during
training, and at inference ML alone may block such a request only when it is ≥ 0.85 confident (otherwise its score is capped at 0.45);
path attacks (`/.git/config`, `/../../etc/passwd`) are still caught by the rules.

**A bug the live test found.** An early model used the *number of request headers* as a feature. CSIC requests have ~10 headers,
synthetic ones 2–3 and real browsers 6–8, so 12 % of benign live traffic was blocked while the offline evaluation looked fine.
Headers are now never an ML feature (only the rules inspect selected headers) — a good example of why the evaluation includes a
real HTTP run.

## Rules (`waf/rules.py`)

* Each rule has an id, a category, a weight in (0,1], one or more *views* to match and optional location scope / skip.
* Rule scores combine with a **noisy-OR** (`1 − Π(1 − wᵢ)`), each rule counted once per request.
* A cheap pre-filter skips values without any suspicious character or keyword, so ordinary traffic costs ~0.4 ms.
* Evasion handling: repeated decoding, case folding, SQL-comment removal (`UN/**/ION`, `/*!50000UNION*/`), whitespace
  collapse, null-byte removal, overlong UTF-8, and a rule that flags 3+ layers of encoding on its own.

## ML (`waf/ml.py`, `waf/features.py`)

| Model | Input | Role |
|---|---|---|
| TF-IDF char 2-5-grams + logistic regression | decoded request text with the URL *path shape* only (`/seg/seg`) so it does not memorise site-specific names | lexical attack patterns |
| HistGradientBoosting | 60 lexical features + the rule engine's per-category scores | learns how reliable each rule is and combines it with statistics |
| IsolationForest | 60 lexical features, **trained on benign traffic only** | novelty score for never-seen attack styles (weight 0.1) |

Training data: CSIC-2010 (normal + anomalous HTTP traffic) and 12 000 synthetic *benign* requests of generic web traffic
(`waf/synth.py`) so the models do not equate "different from the Spanish shop" with "attack".

`waf/fastinfer.py` copies the fitted trees into plain Python lists and walks them directly. scikit-learn's per-call overhead is
10–20 ms; this path is ~0.3 ms and verified bit-identical to scikit-learn (`tests/test_ml.py`).

## Gateway (`waf/api.py`)

* Transparent reverse proxy (request handling runs in worker threads with a synchronous httpx client, which is ~5x faster than the async client on Windows): every path except `/__waf/*` is inspected and forwarded to `WAF_UPSTREAM` (raw path and
  query string are preserved byte for byte, repeated `Set-Cookie` headers are kept).
* Modes: **block** (403 + reference id) or **monitor** (forward, but log as "detected"). Sensitivity 1–3 changes the threshold
  (0.65 / 0.50 / 0.35). Both are switchable live from the dashboard.
* Hardening of the WAF itself: field length cap (16 KB), body inspection cap (256 KB), hard body limit (8 MB → 413),
  per-IP rate limiting (→ 429), optional admin token for config/clear endpoints, ReDoS test in the suite.
* Observability: in-memory ring buffer for the dashboard + `data/events.jsonl` audit log of every blocked request.

## Repository layout

```
waf/            the product: parser, rules, features, ML, engine, gateway, dashboard (static/)
demo_app/       deliberately vulnerable demo shop used as the protected target
evaluation/     self-made corpus, blind hold-out, evaluation runner, generated REPORT.md + charts
tests/          pytest suite (unit, ML equivalence, gateway behaviour)
data/csic2010/  public dataset used for training and for the hold-out evaluation
docs/           this file + the original project presentation
```
