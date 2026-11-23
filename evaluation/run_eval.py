"""Full evaluation of the WAF.   python -m waf eval        (or: python -m evaluation.run_eval)

Part A  CSIC-2010 hold-out        public labelled dataset the models never saw (rules vs ML vs hybrid)
Part B  Self-made corpus          ~3000 attack/benign requests incl. evasion variants, novel payloads, hard negatives
Part C  Blind hold-out            payloads written after the WAF was frozen
Part D  Live end-to-end           real HTTP: attacks sent to the vulnerable demo shop directly and through the WAF
Part E  Performance               inspection latency + request overhead + throughput

Everything is written to evaluation/results/ (REPORT.md, results.json, predictions.csv, *.png).
"""
from __future__ import annotations

import csv
import json
import os
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RESULTS = Path(__file__).resolve().parent / "results"

from waf.dataset import load_csic                      # noqa: E402
from waf.engine import Engine, cap_no_data                          # noqa: E402
from waf.features import ALL_NAMES                     # noqa: E402
from waf.ml import featurize_many                      # noqa: E402
from waf.request import Request                        # noqa: E402
from waf.rules import CATEGORIES                       # noqa: E402

from .blind import build_blind                         # noqa: E402
from .corpus import Sample, build_corpus               # noqa: E402

RULE_COL = ALL_NAMES.index("rule_score")


# ------------------------------------------------------------------------------------------ metrics
def confusion(y, pred) -> dict:
    y, pred = np.asarray(y).astype(int), np.asarray(pred).astype(int)
    tp = int(((y == 1) & (pred == 1)).sum()); fp = int(((y == 0) & (pred == 1)).sum())
    tn = int(((y == 0) & (pred == 0)).sum()); fn = int(((y == 1) & (pred == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "accuracy": (tp + tn) / max(1, len(y))}


def roc_points(y, score):
    from sklearn.metrics import roc_auc_score, roc_curve
    fpr, tpr, _ = roc_curve(y, score)
    return fpr, tpr, float(roc_auc_score(y, score))


def pct(x, q):
    return float(np.percentile(x, q)) if len(x) else 0.0


# ------------------------------------------------------------------------------------------ Part A: CSIC
def part_csic(engine: Engine, quick: bool) -> dict:
    print("[A] CSIC-2010 hold-out ...")
    items = load_csic("test", limit=6000 if quick else None)
    reqs = [r for r, _ in items]
    y = np.array([l for _, l in items])
    t0 = time.time()
    texts, X = featurize_many(reqs)
    p = engine.ml.predict_arrays(texts, X)
    rule = X[:, RULE_COL]
    nodata = np.array([not r.query and not r.body.strip() for r in reqs])
    ml = np.where(nodata, [cap_no_data(v) for v in p["p_ml"]], p["p_ml"])      # same cap the live engine applies
    hyb = np.array([engine.fuse(r, m) for r, m in zip(rule, ml)])
    thr = engine.threshold
    res = {"n": int(len(y)), "n_attack": int(y.sum()), "n_benign": int((1 - y).sum()), "threshold": thr, "modes": {}, "curves": {}}
    for name, sc in (("rules", rule), ("ml", ml), ("hybrid", hyb)):
        m = confusion(y, sc >= thr)
        fpr, tpr, auc = roc_points(y, sc)
        m["auc"] = auc
        res["modes"][name] = m
        res["curves"][name] = (fpr[::max(1, len(fpr) // 400)].tolist(), tpr[::max(1, len(tpr) // 400)].tolist())
    res["nodata_share"] = {"attacks": float(nodata[y == 1].mean()), "benign": float(nodata[y == 0].mean())}
    res["modes_with_data"] = {}
    for name, sc in (("rules", rule), ("ml", ml), ("hybrid", hyb)):
        keep = ~nodata
        res["modes_with_data"][name] = {**confusion(y[keep], sc[keep] >= thr), "auc": roc_points(y[keep], sc[keep])[2]}
    sweep = []
    for t in np.linspace(0.05, 0.95, 19):
        m = confusion(y, hyb >= t)
        sweep.append({"threshold": float(t), **{k: m[k] for k in ("precision", "recall", "f1", "fpr")}})
    res["sweep"] = sweep
    res["components_auc"] = {"logreg_ngram": roc_points(y, p["p_lr"])[2], "gradient_boosting": roc_points(y, p["p_gb"])[2],
                             "novelty_detector": roc_points(y, p["anomaly"])[2]}
    print(f"    done in {time.time() - t0:.0f}s: hybrid F1={res['modes']['hybrid']['f1']:.4f} AUC={res['modes']['hybrid']['auc']:.4f}")
    return res


# ------------------------------------------------------------------------------------------ Part B/C: corpora
def run_corpus(engine: Engine, corpus: list[Sample]) -> tuple[list[dict], list[float]]:
    rows, lat = [], []
    for s in corpus:
        d = engine.inspect(Request.from_url(s.method, s.url, s.headers, s.body))
        lat.append(d.latency_ms)
        rows.append({"id": s.id, "label": s.label, "category": s.category, "tier": s.tier, "note": s.note, "method": s.method,
                     "url": s.url[:160], "body": s.body[:90].replace("\n", " "), "rule": d.rule_score, "ml": d.ml_score, "anomaly": d.anomaly, "hybrid": d.score,
                     "pred_cat": d.category or "", "rules_hit": ",".join(m["rule"] for m in d.matches[:3])})
    return rows, lat


def summarise(rows: list[dict], thr: float) -> dict:
    out: dict = {"modes": {}, "by_tier": {}, "by_category": {}}
    y = [r["label"] for r in rows]
    for mode in ("rule", "ml", "hybrid"):
        pred = [r[mode] >= thr for r in rows]
        out["modes"][{"rule": "rules"}.get(mode, mode)] = confusion(y, pred)
    for tier in sorted({r["tier"] for r in rows}):
        sub = [r for r in rows if r["tier"] == tier]
        entry = {"n": len(sub)}
        for mode in ("rule", "ml", "hybrid"):
            hit = sum(r[mode] >= thr for r in sub)
            entry[{"rule": "rules"}.get(mode, mode)] = hit / len(sub)
        out["by_tier"][tier] = entry
    for cat in sorted({r["category"] for r in rows if r["label"]}):
        sub = [r for r in rows if r["category"] == cat]
        entry = {"n": len(sub)}
        for mode in ("rule", "ml", "hybrid"):
            entry[{"rule": "rules"}.get(mode, mode)] = sum(r[mode] >= thr for r in sub) / len(sub)
        out["by_category"][cat] = entry
    out["false_positives"] = [{k: r[k] for k in ("tier", "note", "url", "body", "rule", "ml", "hybrid", "rules_hit")} for r in rows
                              if r["label"] == 0 and r["hybrid"] >= thr][:25]
    out["misses"] = [{k: r[k] for k in ("category", "tier", "note", "url", "body", "rule", "ml", "hybrid")} for r in rows
                     if r["label"] == 1 and r["hybrid"] < thr][:25]
    return out


# ------------------------------------------------------------------------------------------ Part D/E: live
class Stack:
    def __init__(self, demo_port=19000, waf_port=18000):
        self.demo_port, self.waf_port = demo_port, waf_port
        self.procs: list[subprocess.Popen] = []

    def __enter__(self):
        import requests
        env = dict(os.environ, WAF_UPSTREAM=f"http://127.0.0.1:{self.demo_port}", WAF_RATE_LIMIT="0", WAF_MODE="block", PYTHONPATH=str(ROOT))
        self.procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "demo_app.app:app", "--host", "127.0.0.1", "--port", str(self.demo_port),
                                            "--log-level", "error"], cwd=ROOT, env=env))
        self.procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "waf.api:app_factory", "--factory", "--host", "127.0.0.1",
                                            "--port", str(self.waf_port), "--log-level", "error"], cwd=ROOT, env=env))
        for port, path in ((self.demo_port, "/healthz"), (self.waf_port, "/__waf/api/health")):
            for _ in range(120):
                try:
                    if requests.get(f"http://127.0.0.1:{port}{path}", timeout=1).status_code == 200:
                        break
                except requests.RequestException:
                    time.sleep(0.5)
            else:
                raise RuntimeError(f"service on :{port} did not start")
        return self

    def __exit__(self, *a):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def _send(session, base: str, s: Sample):
    t0 = time.perf_counter()
    try:
        r = session.request(s.method, base + s.url, headers=s.headers, data=s.body.encode("utf-8") if s.body else None,
                            allow_redirects=False, timeout=20)
    except Exception as e:                                    # client-side failure (e.g. illegal header bytes)
        return {"status": -1, "text": "", "ms": 0.0, "blocked": False, "err": type(e).__name__}
    ms = (time.perf_counter() - t0) * 1000
    txt = r.text[:4000] if r.status_code != 403 else ""
    return {"status": r.status_code, "text": txt, "ms": ms, "blocked": r.status_code == 403 and r.headers.get("X-WAF-Action") == "blocked", "err": ""}


def part_live(corpus: list[Sample], quick: bool) -> dict:
    import requests
    print("[D/E] live end-to-end run (demo shop + WAF gateway on localhost) ...")
    sample = corpus if not quick else corpus[::4]
    with Stack() as st:
        direct, waf = f"http://127.0.0.1:{st.demo_port}", f"http://127.0.0.1:{st.waf_port}"
        s_direct, s_waf = requests.Session(), requests.Session()
        for sess in (s_direct, s_waf):
            sess.mount("http://", requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32))
        with ThreadPoolExecutor(8) as ex:
            d_res = list(ex.map(lambda s: _send(s_direct, direct, s), sample))
            w_res = list(ex.map(lambda s: _send(s_waf, waf, s), sample))
        att = [(s, d, w) for s, d, w in zip(sample, d_res, w_res) if s.label == 1 and d["status"] != -1]
        ben = [(s, d, w) for s, d, w in zip(sample, d_res, w_res) if s.label == 0 and d["status"] != -1]
        exploited_direct = [(s, d, w) for s, d, w in att if "EXPLOITED:" in d["text"]]
        exploited_waf = [(s, d, w) for s, d, w in exploited_direct if "EXPLOITED:" in w["text"]]
        out = {
            "n_attack": len(att), "n_benign": len(ben), "client_errors": sum(1 for d in d_res if d["status"] == -1),
            "attacks_blocked": sum(w["blocked"] for _, _, w in att),
            "benign_blocked": sum(w["blocked"] for _, _, w in ben),
            "benign_status_changed": sum(1 for _, d, w in ben if d["status"] != w["status"] and not w["blocked"]),
            "exploitable_direct": len(exploited_direct), "exploited_through_waf": len(exploited_waf),
            "exploit_by_type_direct": _count(exploited_direct, "d"), "exploit_by_type_waf": _count(exploited_waf, "w"),
            "leaked": [{"category": s.category, "url": s.url[:100]} for s, _, _ in exploited_waf][:20],
        }
        out["attack_block_rate"] = out["attacks_blocked"] / max(1, out["n_attack"])
        out["benign_block_rate"] = out["benign_blocked"] / max(1, out["n_benign"])
        out["exploit_prevention"] = 1 - out["exploited_through_waf"] / max(1, out["exploitable_direct"])
        # -------- performance (benign traffic only)
        bs = [s for s, _, _ in ben if s.method == "GET"][:300]
        for sess, base in ((s_direct, direct), (s_waf, waf)):
            for s in bs[:40]:
                _send(sess, base, s)                          # warm-up
        seq = {}
        for name, sess, base in (("direct", s_direct, direct), ("waf", s_waf, waf)):
            ms = [_send(sess, base, s)["ms"] for s in bs]
            seq[name] = {"p50": pct(ms, 50), "p95": pct(ms, 95), "p99": pct(ms, 99), "mean": statistics.mean(ms)}
        bulk = [s for s, _, _ in ben][:1500]
        thr = {}
        for name, sess, base in (("direct", s_direct, direct), ("waf", s_waf, waf)):
            t0 = time.perf_counter()
            with ThreadPoolExecutor(16) as ex:
                list(ex.map(lambda s: _send(sess, base, s), bulk))
            thr[name] = len(bulk) / (time.perf_counter() - t0)
        out["latency"] = seq
        out["throughput_rps"] = thr
        out["overhead_ms_p50"] = seq["waf"]["p50"] - seq["direct"]["p50"]
        print(f"    attacks blocked {out['attacks_blocked']}/{out['n_attack']}, exploitable direct {out['exploitable_direct']}, "
              f"through WAF {out['exploited_through_waf']}, benign blocked {out['benign_blocked']}/{out['n_benign']}")
        return out


def _count(rows, which) -> dict:
    import re
    c: dict[str, int] = defaultdict(int)
    for s, d, w in rows:
        m = re.search(r"EXPLOITED:([a-z_]+)", (d if which == "d" else w)["text"])
        c[m.group(1) if m else "?"] += 1
    return dict(c)


# ------------------------------------------------------------------------------------------ charts
def charts(res: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.alpha": .25})
    col = {"rules": "#e67e22", "ml": "#3b82f6", "hybrid": "#10b981"}

    a = res["csic"]
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    for k in ("rules", "ml", "hybrid"):
        fpr, tpr = a["curves"][k]
        ax[0].plot(fpr, tpr, label=f"{k} (AUC {a['modes'][k]['auc']:.3f})", color=col[k], lw=2)
    ax[0].plot([0, 1], [0, 1], "--", color="grey", lw=1); ax[0].set_xlabel("False positive rate"); ax[0].set_ylabel("True positive rate")
    ax[0].set_title("CSIC-2010 hold-out: ROC"); ax[0].legend(loc="lower right")
    sw = a["sweep"]
    for k, c in (("precision", "#3b82f6"), ("recall", "#10b981"), ("fpr", "#ef4444")):
        ax[1].plot([s["threshold"] for s in sw], [s[k] for s in sw], label=k, color=c, lw=2)
    ax[1].axvline(a["threshold"], ls="--", color="grey"); ax[1].set_xlabel("Decision threshold (hybrid score)"); ax[1].set_title("Threshold sweep (dashed = default)")
    ax[1].legend()
    fig.tight_layout(); fig.savefig(RESULTS / "fig1_csic.png", dpi=140); plt.close(fig)

    b = res["corpus"]["by_category"]
    cats = sorted(b, key=lambda c: b[c]["hybrid"])
    fig, ax = plt.subplots(figsize=(9, 6))
    h = 0.27
    for i, (k, off) in enumerate((("rules", -h), ("ml", 0), ("hybrid", h))):
        ax.barh(np.arange(len(cats)) + off, [b[c][k] * 100 for c in cats], h, label=k, color=col[k])
    ax.set_yticks(np.arange(len(cats))); ax.set_yticklabels([CATEGORIES.get(c, c) for c in cats]); ax.set_xlim(0, 105)
    ax.set_xlabel("Attacks detected (%)"); ax.set_title("Self-made corpus: detection rate per attack category"); ax.legend(loc="lower right")
    fig.tight_layout(); fig.savefig(RESULTS / "fig2_categories.png", dpi=140); plt.close(fig)

    t = res["corpus"]["by_tier"]; bl = res.get("blind", {}).get("by_tier", {})
    tiers = [x for x in ("classic", "evasive", "novel") if x in t]
    fig, ax = plt.subplots(figsize=(8, 4))
    labels = tiers + (["blind"] if "blind" in bl else [])
    data = {k: [t[x][k] * 100 for x in tiers] + ([bl["blind"][k] * 100] if "blind" in bl else []) for k in ("rules", "ml", "hybrid")}
    for i, k in enumerate(("rules", "ml", "hybrid")):
        ax.bar(np.arange(len(labels)) + (i - 1) * .27, data[k], .27, label=k, color=col[k])
    ax.set_xticks(np.arange(len(labels))); ax.set_xticklabels(labels); ax.set_ylim(0, 108); ax.set_ylabel("Attacks detected (%)")
    ax.set_title("Detection by attack tier"); ax.legend(loc="lower right")
    fig.tight_layout(); fig.savefig(RESULTS / "fig3_tiers.png", dpi=140); plt.close(fig)

    lat = res["performance"]["inspection_ms"]
    fig, ax = plt.subplots(1, 2 if "live" in res else 1, figsize=(10 if "live" in res else 5.5, 3.8))
    ax = np.atleast_1d(ax)
    ax[0].hist(lat["samples"], bins=60, color="#10b981"); ax[0].set_xlabel("WAF inspection time per request (ms)"); ax[0].set_ylabel("requests")
    ax[0].set_title(f"Inspection latency (p50 {lat['p50']:.2f} ms, p99 {lat['p99']:.2f} ms)")
    if "live" in res:
        lv = res["live"]["latency"]
        ks = ["p50", "p95", "p99"]
        ax[1].bar(np.arange(3) - .2, [lv["direct"][k] for k in ks], .4, label="direct to app", color="#94a3b8")
        ax[1].bar(np.arange(3) + .2, [lv["waf"][k] for k in ks], .4, label="through WAF", color="#10b981")
        ax[1].set_xticks(range(3)); ax[1].set_xticklabels(ks); ax[1].set_ylabel("end-to-end HTTP latency (ms)"); ax[1].legend()
        ax[1].set_title("Request latency, benign traffic")
    fig.tight_layout(); fig.savefig(RESULTS / "fig4_latency.png", dpi=140); plt.close(fig)


# ------------------------------------------------------------------------------------------ report
def pc(x: float) -> str:
    return f"{x * 100:.2f}%"


def write_report(res: dict) -> None:
    a, c, bl = res["csic"], res["corpus"], res.get("blind")
    L = []
    w = L.append
    w("# CyberSentinel WAF - Evaluation Report\n")
    w(f"_Generated {time.strftime('%Y-%m-%d %H:%M:%S')} by `python -m waf eval`. Every number below is produced by the scripts in `evaluation/`; "
      f"nothing is hand-edited._\n")
    w("## How to read this\n")
    w("| Part | Data | Why it matters |\n|---|---|---|\n"
      f"| A | CSIC-2010 hold-out ({a['n']:,} requests) | Public, independently labelled dataset. Models never saw these requests. |\n"
      f"| B | Self-made corpus ({sum(v['n'] for v in c['by_tier'].values()):,} requests) | Many attack families, evasion variants, novel payloads and harmless-but-scary text. **Rules were tuned on this corpus, so rule numbers here are optimistic.** |\n"
      + (f"| C | Blind hold-out ({sum(v['n'] for v in bl['by_tier'].values())} requests) | Written after the WAF was frozen, never used for tuning - the honest generalisation number. |\n" if bl else "")
      + "| D | Live HTTP run | Real requests to a deliberately vulnerable shop, directly and through the WAF. |\n"
      "| E | Performance | Inspection latency, end-to-end overhead and throughput. |\n")
    w("Decision threshold: hybrid score >= %.2f (paranoia level 2).\n" % a["threshold"])

    w("## A. CSIC-2010 hold-out\n")
    w(f"{a['n_attack']:,} attacks / {a['n_benign']:,} valid requests. Training used only the *other* half of the anomalous file and the separate training file.\n")
    w("| Detector | Precision | Recall | F1 | False-positive rate | ROC AUC |\n|---|---|---|---|---|---|")
    for k, nm in (("rules", "Signature rules only"), ("ml", "ML ensemble only"), ("hybrid", "**Hybrid (rules + ML)**")):
        m = a["modes"][k]
        w(f"| {nm} | {pc(m['precision'])} | {pc(m['recall'])} | {pc(m['f1'])} | {pc(m['fpr'])} | {m['auc']:.4f} |")
    nd = a["nodata_share"]
    w(f"\n**Requests that carry data (query string or body) only** - {pc(1 - nd['attacks'])} of the attacks and {pc(1 - nd['benign'])} of the valid requests. "
      f"The other {pc(nd['attacks'])} of CSIC 'attacks' are parameterless requests (random non-existent file names, `GET /`, parameter stripping) with nothing a payload detector can inspect:\n")
    w("| Detector | Precision | Recall | F1 | False-positive rate | ROC AUC |\n|---|---|---|---|---|---|")
    for k, nm in (("rules", "Signature rules only"), ("ml", "ML ensemble only"), ("hybrid", "**Hybrid (rules + ML)**")):
        m = a["modes_with_data"][k]
        w(f"| {nm} | {pc(m['precision'])} | {pc(m['recall'])} | {pc(m['f1'])} | {pc(m['fpr'])} | {m['auc']:.4f} |")
    ca = a["components_auc"]
    w(f"\nML components (ROC AUC): n-gram logistic regression {ca['logreg_ngram']:.4f}, gradient boosting {ca['gradient_boosting']:.4f}, "
      f"isolation-forest novelty detector {ca['novelty_detector']:.4f}.\n")
    w("> Note: CSIC-2010 'anomalous' traffic also contains requests that are malformed or tampered but contain no classic attack signature "
      "(that is why signature rules alone reach only ~20% recall there while ML detects most of the rest).\n")
    w("![CSIC](fig1_csic.png)\n")

    def table(title, s):
        w(f"### {title}\n")
        w("| Detector | Precision | Recall | F1 | False-positive rate |\n|---|---|---|---|---|")
        for k, nm in (("rules", "Rules only"), ("ml", "ML only"), ("hybrid", "**Hybrid**")):
            m = s["modes"][k]
            w(f"| {nm} | {pc(m['precision'])} | {pc(m['recall'])} | {pc(m['f1'])} | {pc(m['fpr'])} |")
        w("")
        w("| Tier | n | Rules | ML | Hybrid |\n|---|---|---|---|---|")
        for tier, e in s["by_tier"].items():
            lab = "attacks detected" if tier in ("classic", "evasive", "novel", "blind") else "benign flagged, lower is better"
            w(f"| {tier} ({lab}) | {e['n']} | {pc(e['rules'])} | {pc(e['ml'])} | {pc(e['hybrid'])} |")
        w("")

    w("## B. Self-made corpus\n")
    table("Overall and by tier", c)
    w("### Detection per attack category (hybrid)\n")
    w("| Category | n | Rules | ML | Hybrid |\n|---|---|---|---|---|")
    for cat, e in sorted(c["by_category"].items(), key=lambda kv: kv[1]["hybrid"]):
        w(f"| {CATEGORIES.get(cat, cat)} | {e['n']} | {pc(e['rules'])} | {pc(e['ml'])} | {pc(e['hybrid'])} |")
    w("\n![categories](fig2_categories.png)\n![tiers](fig3_tiers.png)\n")
    if c["false_positives"]:
        w("**False positives (benign requests that were blocked, first 25):**\n")
        for f in c["false_positives"]:
            w(f"- `{(f['url'] + ' ' + f['body'])[:110]}` ({f['tier']}; rule {f['rule']:.2f}, ml {f['ml']:.2f}; {f['rules_hit'] or 'no rule'})")
        w("")
    if c["misses"]:
        w("**Missed attacks (first 25):**\n")
        for f in c["misses"]:
            w(f"- [{f['category']}/{f['tier']}/{f['note']}] `{(f['url'] + ' ' + f['body'])[:110]}` (rule {f['rule']:.2f}, ml {f['ml']:.2f})")
        w("")

    if bl:
        w("## C. Blind hold-out (written after the WAF was frozen)\n")
        table("Results", bl)
        if bl["false_positives"]:
            w("False positives:\n")
            for f in bl["false_positives"]:
                w(f"- `{(f['url'] + ' ' + f['body'])[:120]}` (rule {f['rule']:.2f}, ml {f['ml']:.2f}; {f['rules_hit'] or 'no rule'})")
            w("")
        if bl["misses"]:
            w("Missed attacks:\n")
            for f in bl["misses"]:
                w(f"- [{f['category']}] `{(f['url'] + ' ' + f['body'])[:120]}` (rule {f['rule']:.2f}, ml {f['ml']:.2f})")
            w("")

    lv = res.get("live")
    if lv:
        w("## D. Live end-to-end test (real HTTP)\n")
        w("Requests were sent over HTTP twice: straight to the vulnerable demo shop, then through the WAF gateway. "
          "`EXPLOITED:` markers in the shop's response prove an attack actually worked (real SQL injection and path traversal; "
          "shell/SSRF/XXE sinks are simulated).\n")
        w("| Metric | Value |\n|---|---|")
        w(f"| Attack requests sent | {lv['n_attack']} |")
        w(f"| Attacks blocked by the WAF (HTTP 403) | {lv['attacks_blocked']} ({pc(lv['attack_block_rate'])}) |")
        w(f"| Benign requests sent | {lv['n_benign']} |")
        w(f"| Benign requests blocked (false positives) | {lv['benign_blocked']} ({pc(lv['benign_block_rate'])}) |")
        w(f"| Benign requests whose response changed through the WAF | {lv['benign_status_changed']} |")
        w(f"| Attacks that **successfully exploited the unprotected app** | {lv['exploitable_direct']} |")
        w(f"| ...of those, still successful **through the WAF** | {lv['exploited_through_waf']} |")
        w(f"| **Exploit prevention** | **{pc(lv['exploit_prevention'])}** |\n")
        if lv["exploit_by_type_direct"]:
            w("| Exploit type | Worked directly | Worked through WAF |\n|---|---|---|")
            for t, n in sorted(lv["exploit_by_type_direct"].items()):
                w(f"| {t} | {n} | {lv['exploit_by_type_waf'].get(t, 0)} |")
            w("")
        if lv["leaked"]:
            w("Attacks that got through:\n")
            for l in lv["leaked"]:
                w(f"- [{l['category']}] `{l['url']}`")
            w("")

    p = res["performance"]
    w("## E. Performance\n")
    il = p["inspection_ms"]
    w(f"- **WAF inspection time** (rules + ML, single request, in-process): p50 {il['p50']:.2f} ms, p95 {il['p95']:.2f} ms, p99 {il['p99']:.2f} ms, mean {il['mean']:.2f} ms.")
    if lv:
        s = lv["latency"]
        w(f"- **End-to-end HTTP latency** (benign GETs, sequential): direct p50 {s['direct']['p50']:.2f} ms -> through WAF p50 {s['waf']['p50']:.2f} ms "
          f"(overhead {lv['overhead_ms_p50']:.2f} ms); p95 {s['direct']['p95']:.2f} -> {s['waf']['p95']:.2f} ms.")
        t = lv["throughput_rps"]
        w(f"- **Throughput** (16 concurrent clients, one WAF process): direct {t['direct']:.0f} req/s, through WAF {t['waf']:.0f} req/s.")
    w("\n![latency](fig4_latency.png)\n")
    w("## Limitations (read before quoting numbers)\n")
    w("- The ML models were trained on one public dataset (CSIC-2010: a single Spanish web shop, 2010-era attacks) plus synthetic *benign* text; "
      "attack knowledge outside that distribution comes from the hand-written rules.\n"
      "- The self-made corpus was used while writing rules, so Part B overstates rule performance; Part C and Part A are the unbiased numbers.\n"
      "- Hard-negative text that contains real code or URLs (e.g. a developer pasting `http://localhost:3000`) can still be blocked; use *Relaxed* sensitivity or Monitor mode for such sites.\n"
      "- The demo shop is small; the live test shows the mechanism works end-to-end but is not a substitute for a production pen-test.\n")
    (RESULTS / "REPORT.md").write_text("\n".join(L), encoding="utf-8")


# ------------------------------------------------------------------------------------------ main
def run(quick: bool = False) -> dict:
    RESULTS.mkdir(parents=True, exist_ok=True)
    engine = Engine.load()
    if engine.ml is None:
        raise SystemExit("No trained model: run `python -m waf train` first.")
    res: dict = {"quick": quick, "generated": time.strftime("%Y-%m-%d %H:%M:%S")}
    res["csic"] = part_csic(engine, quick)

    print("[B] self-made corpus ...")
    corpus = build_corpus()
    if quick:
        corpus = corpus[::3]
    rows, lat = run_corpus(engine, corpus)
    res["corpus"] = summarise(rows, engine.threshold)
    print(f"    hybrid F1={res['corpus']['modes']['hybrid']['f1']:.4f}  FPR={res['corpus']['modes']['hybrid']['fpr']:.4f}")

    print("[C] blind hold-out ...")
    brows, blat = run_corpus(engine, build_blind())
    res["blind"] = summarise(brows, engine.threshold)
    print(f"    hybrid recall={res['blind']['modes']['hybrid']['recall']:.4f}  FPR={res['blind']['modes']['hybrid']['fpr']:.4f}")
    lat_all = lat + blat
    res["performance"] = {"inspection_ms": {"p50": pct(lat_all, 50), "p95": pct(lat_all, 95), "p99": pct(lat_all, 99),
                                           "mean": statistics.mean(lat_all), "samples": lat_all[::max(1, len(lat_all) // 2000)]}}

    with (RESULTS / "predictions.csv").open("w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list((rows + brows)[0].keys()))
        wr.writeheader(); wr.writerows(rows + brows)

    if not quick:
        res["live"] = part_live(build_corpus() + build_blind(), quick=False)
    charts(res)
    slim = json.loads(json.dumps(res, default=float))
    slim["performance"]["inspection_ms"].pop("samples", None)
    for v in slim["csic"]["curves"].values():
        v.clear()
    (RESULTS / "results.json").write_text(json.dumps(slim, indent=2), encoding="utf-8")
    write_report(res)
    print(f"\nReport written to {RESULTS / 'REPORT.md'}")
    return res


if __name__ == "__main__":
    run(quick="--quick" in sys.argv)
