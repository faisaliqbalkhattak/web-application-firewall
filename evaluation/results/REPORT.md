# CyberSentinel WAF - Evaluation Report

_Generated 2026-11-23 16:15:29 by `python -m waf eval`. Every number below is produced by the scripts in `evaluation/`; nothing is hand-edited._

## How to read this

| Part | Data | Why it matters |
|---|---|---|
| A | CSIC-2010 hold-out (48,533 requests) | Public, independently labelled dataset. Models never saw these requests. |
| B | Self-made corpus (3,046 requests) | Many attack families, evasion variants, novel payloads and harmless-but-scary text. **Rules were tuned on this corpus, so rule numbers here are optimistic.** |
| C | Blind hold-out (270 requests) | Written after the WAF was frozen, never used for tuning - the honest generalisation number. |
| D | Live HTTP run | Real requests to a deliberately vulnerable shop, directly and through the WAF. |
| E | Performance | Inspection latency, end-to-end overhead and throughput. |

Decision threshold: hybrid score >= 0.50 (paranoia level 2).

## A. CSIC-2010 hold-out

12,533 attacks / 36,000 valid requests. Training used only the *other* half of the anomalous file and the separate training file.

| Detector | Precision | Recall | F1 | False-positive rate | ROC AUC |
|---|---|---|---|---|---|
| Signature rules only | 100.00% | 20.86% | 34.52% | 0.00% | 0.6043 |
| ML ensemble only | 97.26% | 81.42% | 88.64% | 0.80% | 0.9867 |
| **Hybrid (rules + ML)** | 97.26% | 81.43% | 88.64% | 0.80% | 0.9867 |

**Requests that carry data (query string or body) only** - 78.17% of the attacks and 44.44% of the valid requests. The other 21.83% of CSIC 'attacks' are parameterless requests (random non-existent file names, `GET /`, parameter stripping) with nothing a payload detector can inspect:

| Detector | Precision | Recall | F1 | False-positive rate | ROC AUC |
|---|---|---|---|---|---|
| Signature rules only | 100.00% | 26.65% | 42.09% | 0.00% | 0.6333 |
| ML ensemble only | 97.12% | 98.82% | 97.96% | 1.79% | 0.9988 |
| **Hybrid (rules + ML)** | 97.12% | 98.82% | 97.96% | 1.79% | 0.9988 |

ML components (ROC AUC): n-gram logistic regression 0.9690, gradient boosting 0.9796, isolation-forest novelty detector 0.6090.

> Note: CSIC-2010 'anomalous' traffic also contains requests that are malformed or tampered but contain no classic attack signature (that is why signature rules alone reach only ~20% recall there while ML detects most of the rest).

![CSIC](fig1_csic.png)

## B. Self-made corpus

### Overall and by tier

| Detector | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Rules only | 99.59% | 99.90% | 99.74% | 0.19% |
| ML only | 99.84% | 62.81% | 77.11% | 0.05% |
| **Hybrid** | 99.79% | 99.90% | 99.85% | 0.10% |

| Tier | n | Rules | ML | Hybrid |
|---|---|---|---|---|
| classic (attacks detected) | 484 | 100.00% | 54.75% | 100.00% |
| evasive (attacks detected) | 350 | 100.00% | 77.14% | 100.00% |
| hard (benign flagged, lower is better) | 98 | 4.08% | 1.02% | 2.04% |
| normal (benign flagged, lower is better) | 1980 | 0.00% | 0.00% | 0.00% |
| novel (attacks detected) | 134 | 99.25% | 54.48% | 99.25% |

### Detection per attack category (hybrid)

| Category | n | Rules | ML | Hybrid |
|---|---|---|---|---|
| Template Injection | 70 | 98.57% | 55.71% | 98.57% |
| OS Command Injection | 124 | 100.00% | 65.32% | 100.00% |
| CRLF / Header Injection | 24 | 100.00% | 70.83% | 100.00% |
| Insecure Deserialization | 14 | 100.00% | 28.57% | 100.00% |
| Log4Shell / OGNL / Shellshock | 42 | 100.00% | 42.86% | 100.00% |
| LDAP / XPath Injection | 36 | 100.00% | 69.44% | 100.00% |
| NoSQL Injection | 22 | 100.00% | 0.00% | 100.00% |
| Buffer Overflow / Format String | 14 | 100.00% | 57.14% | 100.00% |
| Path Traversal / LFI | 118 | 100.00% | 55.08% | 100.00% |
| Prototype Pollution | 8 | 100.00% | 0.00% | 100.00% |
| Code Injection / RCE | 30 | 100.00% | 76.67% | 100.00% |
| Reconnaissance / Info Disclosure | 28 | 100.00% | 14.29% | 100.00% |
| Attack Tool / Scanner | 18 | 100.00% | 0.00% | 100.00% |
| SQL Injection | 160 | 100.00% | 81.25% | 100.00% |
| Server-Side Include | 16 | 100.00% | 100.00% | 100.00% |
| Server-Side Request Forgery | 100 | 100.00% | 58.00% | 100.00% |
| Cross-Site Scripting | 128 | 100.00% | 89.06% | 100.00% |
| XML External Entity | 16 | 100.00% | 37.50% | 100.00% |

![categories](fig2_categories.png)
![tiers](fig3_tiers.png)

**False positives (benign requests that were blocked, first 25):**

- `/greet?name=http%3A%2F%2Flocalhost%3A3000+is+my+dev+server+%28just+a+note+to+myself%29 ` (hard; rule 0.92, ml 0.46; ssrf-internal)
- `/search?q=http%3A%2F%2Flocalhost%3A3000+is+my+dev+server+%28just+a+note+to+myself%29 ` (hard; rule 0.92, ml 0.54; ssrf-internal)

**Missed attacks (first 25):**

- [ssti/novel/raw-unencoded] `/search?q=@(1+2) ` (rule 0.00, ml 0.07)

## C. Blind hold-out (written after the WAF was frozen)

### Results

| Detector | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Rules only | 98.68% | 95.51% | 97.07% | 1.75% |
| ML only | 100.00% | 56.41% | 72.13% | 0.00% |
| **Hybrid** | 100.00% | 95.51% | 97.70% | 0.00% |

| Tier | n | Rules | ML | Hybrid |
|---|---|---|---|---|
| blind (attacks detected) | 156 | 95.51% | 56.41% | 95.51% |
| blind-benign (benign flagged, lower is better) | 114 | 1.75% | 0.00% | 0.00% |

Missed attacks:

- [recon] `/admin/config.php.bak ` (rule 0.00, ml 0.45)
- [sqli] `/product?id=1%29%29%20OR%20%28%281%3D1 ` (rule 0.00, ml 0.42)
- [recon] `/admin/config.php.bak ` (rule 0.00, ml 0.45)
- [path_traversal] `/search?q=/var/log/auth.log ` (rule 0.00, ml 0.45)
- [ssti] `/comment text=%24%7B%7B%3C%25%5B%25%27%22%7D%7D%25%5C.` (rule 0.00, ml 0.10)
- [ssti] `/comment text=%24%7B%7B%3C%25%5B%25%27%22%7D%7D%25%5C.` (rule 0.00, ml 0.10)
- [sqli] `/login username=1))%20OR%20((1=1&password=alice-pw-123` (rule 0.00, ml 0.02)

## D. Live end-to-end test (real HTTP)

Requests were sent over HTTP twice: straight to the vulnerable demo shop, then through the WAF gateway. `EXPLOITED:` markers in the shop's response prove an attack actually worked (real SQL injection and path traversal; shell/SSRF/XXE sinks are simulated).

| Metric | Value |
|---|---|
| Attack requests sent | 1124 |
| Attacks blocked by the WAF (HTTP 403) | 1116 (99.29%) |
| Benign requests sent | 2192 |
| Benign requests blocked (false positives) | 2 (0.09%) |
| Benign requests whose response changed through the WAF | 0 |
| Attacks that **successfully exploited the unprotected app** | 295 |
| ...of those, still successful **through the WAF** | 0 |
| **Exploit prevention** | **100.00%** |

| Exploit type | Worked directly | Worked through WAF |
|---|---|---|
| cmd_injection | 82 | 0 |
| crlf | 13 | 0 |
| deserialization | 16 | 0 |
| log | 6 | 0 |
| nosql | 20 | 0 |
| path_traversal | 4 | 0 |
| sqli_login | 10 | 0 |
| sqli_union | 14 | 0 |
| ssrf | 51 | 0 |
| ssti | 3 | 0 |
| xss | 62 | 0 |
| xxe | 14 | 0 |

## E. Performance

- **WAF inspection time** (rules + ML, single request, in-process): p50 3.20 ms, p95 5.03 ms, p99 6.43 ms, mean 3.41 ms.
- **End-to-end HTTP latency** (benign GETs, sequential): direct p50 3.12 ms -> through WAF p50 10.09 ms (overhead 6.98 ms); p95 4.74 -> 12.10 ms.
- **Throughput** (16 concurrent clients, one WAF process): direct 465 req/s, through WAF 134 req/s.

![latency](fig4_latency.png)

## Limitations (read before quoting numbers)

- The ML models were trained on one public dataset (CSIC-2010: a single Spanish web shop, 2010-era attacks) plus synthetic *benign* text; attack knowledge outside that distribution comes from the hand-written rules.
- The self-made corpus was used while writing rules, so Part B overstates rule performance; Part C and Part A are the unbiased numbers.
- Hard-negative text that contains real code or URLs (e.g. a developer pasting `http://localhost:3000`) can still be blocked; use *Relaxed* sensitivity or Monitor mode for such sites.
- The demo shop is small; the live test shows the mechanism works end-to-end but is not a substitute for a production pen-test.
