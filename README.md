# 🛡️ CyberSentinel WAF

A **hybrid web application firewall**: 151 hand-written detection rules + a machine-learning ensemble, deployed as a transparent
reverse proxy with a live dashboard. It blocks SQL injection, XSS, path traversal, command injection, SSRF, XXE, template
injection, Log4Shell, NoSQL injection, deserialization attacks and more (19 attack categories) — including evasion tricks such as
double encoding, SQL comments, case mixing and null bytes.

```
 browser ──► CyberSentinel gateway (:8000) ──► your app (:9000)
                │  inspect: decode → 151 rules → ML ensemble → decision (~3 ms)
                └► dashboard + JSON API at /__waf/
```

## Quick start (3 commands)

```powershell
pip install -r requirements.txt
python -m waf up          # starts demo shop + WAF + opens the dashboard
python -m pytest          # optional: 105 tests
```

`python -m waf up` starts the deliberately vulnerable **demo shop** on `:9000` and the **WAF gateway** on `:8000`.
A trained model is included in `models/`; if it is missing or was built with another scikit-learn version it is retrained
automatically (~2 min).

| URL | What |
|---|---|
| http://127.0.0.1:8000/ | the shop **behind** the WAF |
| http://127.0.0.1:9000/ | the same shop **without** protection (compare!) |
| http://127.0.0.1:8000/__waf/ | dashboard: live traffic, attack categories, **Attack Lab**, mode / sensitivity switches |
| http://127.0.0.1:8000/__waf/docs | OpenAPI docs of the control API |

Try it: open the dashboard → *Attack Lab* → pick "SQL injection – UNION data theft" → **Send through gateway**. Switch the mode to
**Monitor** and send it again to watch the unprotected shop leak its user table (`EXPLOITED:sqli_union`).

### Other commands

```powershell
python -m waf serve --upstream http://localhost:3000 --workers 4   # protect YOUR app
python -m waf check "/search?q=' OR 1=1--"                         # inspect one request from the CLI
python -m waf train                                                # retrain the ML models
python -m waf eval                                                 # full evaluation -> evaluation/results/
docker compose up --build                                          # containerised (shop + WAF), untested here*
```

Configuration is by environment variable: `WAF_UPSTREAM`, `WAF_MODE` (`block`|`monitor`), `WAF_PARANOIA` (1 relaxed / 2 balanced /
3 strict), `WAF_RATE_LIMIT` (req/min/IP), `WAF_ADMIN_TOKEN` (protects config endpoints), `WAF_TRUST_PROXY=1` (trust `X-Forwarded-For`).
\* The Dockerfile/compose files were written but Docker was not available on the development machine.

## How well does it work?

All numbers come from `python -m waf eval` (full report with charts: [`evaluation/results/REPORT.md`](evaluation/results/REPORT.md)).

| Test | Data | Result |
|---|---|---|
| **Blind hold-out** (written after the WAF was frozen) | 156 attacks, 114 benign | **95.5 % recall, 0 % false positives** |
| **Live end-to-end** (real HTTP to the vulnerable shop) | 1 124 attacks, 2 192 benign | **99.3 % of attacks blocked; 295 working exploits → 0 through the WAF; 0.09 % benign blocked** |
| Self-made corpus (classic / evasive / novel attacks + hard negatives) | 968 attacks, 2 078 benign | F1 99.85 %, FPR 0.10 % *(rules were tuned on this set – optimistic)* |
| **CSIC-2010 hold-out** (public dataset, models never saw it) | 12 533 attacks, 36 000 valid | requests carrying data: **P 97.1 %, R 98.8 %, F1 98.0 %, AUC 0.999**; all requests: F1 88.6 % † |
| Speed | single process | inspection p50 3.2 ms; +7 ms end-to-end; ~130 req/s per worker (scale with `--workers`) |

† 22 % of the CSIC "attacks" are parameterless requests (random non-existent file names, `GET /`, parameter stripping) that contain
nothing a payload detector can inspect, so they cannot be detected by design — see the report.

Known weak spots (visible in the blind set): short relative-path probes such as `/var/log/auth.log`, `1)) OR ((1=1`-style
parenthesised tautologies, exotic template-injection polyglots, and benign text that pastes a `http://localhost:…` URL (blocked as
SSRF). Use *Relaxed* sensitivity or *Monitor* mode on sites where such input is normal.

## What is inside

```
waf/            the product
  rules.py        151 signature rules, 19 categories, evasion-aware matching
  request.py      request model, multi-layer decoding, CSIC-2010 parser
  features.py     text + numeric features for the ML layer
  ml.py           n-gram logistic regression + gradient boosting + isolation-forest novelty score
  fastinfer.py    0.3 ms single-request tree inference (identical to scikit-learn, tested)
  engine.py       fusion of rules and ML into allow / block, explanations for every decision
  api.py          reverse-proxy gateway + control API (FastAPI)       store.py  event log, stats, rate limiter
  static/         dashboard (single self-contained HTML file, no CDN, works offline)
  train.py  synth.py  dataset.py  __main__.py
demo_app/       deliberately vulnerable demo shop (real SQLi / path traversal, simulated shell / SSRF / XXE sinks)
evaluation/     self-made attack corpus, blind hold-out, runner, generated report + charts
tests/          pytest suite: rules, decoding, engine, ML equivalence, gateway behaviour, ReDoS guard
data/csic2010/  public CSIC-2010 HTTP dataset (training + evaluation)
docs/           ARCHITECTURE.md and the original project presentation
```

Full explanation of the project (problem, architecture, UI, files, tests): [`docs/PROJECT_GUIDE.md`](docs/PROJECT_GUIDE.md). Design notes and fusion formula: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tech stack

Python 3.12 · FastAPI + Uvicorn · httpx · scikit-learn (TF-IDF + logistic regression, HistGradientBoosting, IsolationForest) ·
NumPy / SciPy · matplotlib (reports) · pytest · Docker. The first version of this project used TensorFlow, Redis, nginx and cron;
they were dropped because the ML now runs in ~3 ms on a CPU with scikit-learn alone, which made the stack far simpler to install and run.

## Limitations

* ML knowledge of attacks comes from one 2010 dataset (one shop); everything else is covered by the rules — which are hand-written
  and can be bypassed by an attacker who studies them. This is a learning/prototype WAF, not a replacement for a hardened product
  such as ModSecurity + the OWASP Core Rule Set.
* Request *responses* are not inspected (no data-leak prevention) and WebSocket traffic is not proxied.
* The gateway holds recent events in memory (the audit log of blocked requests is persisted to `data/events.jsonl`).
