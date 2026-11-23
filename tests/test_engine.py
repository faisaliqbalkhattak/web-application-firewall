import json

import numpy as np
import pytest

from waf.engine import Engine
from waf.features import ALL_NAMES, featurize
from waf.request import Request
from waf.rules import run_rules


def req(url, method="GET", body="", headers=None):
    return Request.from_url(method, url, headers or {"User-Agent": "Mozilla/5.0"}, body)


def test_fuse_properties():
    f = Engine.fuse
    assert f(0.0, 0.0) == 0.0
    assert f(0.95, 0.0) >= 0.95                 # strong rule blocks alone
    assert f(0.0, 0.9) >= 0.9                   # confident ML blocks alone
    assert f(0.6, 0.0) < 0.5                    # a lone weak rule must not block
    assert f(0.6, 0.45) >= 0.5                  # weak rule + moderate ML does
    assert f(0.7, 0.3, use_rules=True, use_ml=False) == 0.7
    assert f(0.7, 0.3, use_rules=False, use_ml=True) == 0.3
    for r in np.linspace(0, 1, 11):
        for m in np.linspace(0, 1, 11):
            assert 0 <= f(r, m) <= 1 and f(r, m) >= m


def test_blocks_classic_attacks(engine):
    for url in ["/search?q=%27%20OR%201%3D1--", "/search?q=<script>alert(1)</script>", "/f?name=../../etc/passwd", "/p?h=1;cat+/etc/passwd"]:
        d = engine.inspect(req(url))
        assert d.action == "block" and d.blocked, url
        assert d.category and d.category_name and d.matches


def test_allows_normal_traffic(engine):
    for url in ["/search?q=laptop", "/product?id=3", "/products?page=2&sort=price", "/search?q=O%27Brien"]:
        d = engine.inspect(req(url))
        assert d.action == "allow" and not d.blocked, f"{url}: {d.score} {d.reasons}"


def test_monitor_mode_detects_but_does_not_block(ml):
    e = Engine(ml, mode="monitor")
    d = e.inspect(req("/search?q=<script>alert(1)</script>"))
    assert d.action == "block" and d.blocked is False


def test_paranoia_changes_threshold(ml):
    assert Engine(ml, paranoia=1).threshold > Engine(ml, paranoia=2).threshold > Engine(ml, paranoia=3).threshold


def test_decision_is_json_serialisable_and_explains_itself(engine):
    d = engine.inspect(req("/search?q=1 UNION SELECT user,pass FROM users"))
    js = json.loads(json.dumps(d.as_dict()))
    assert js["action"] == "block" and js["reasons"] and js["matches"][0]["rule"]
    assert 0 <= js["score"] <= 1 and js["latency_ms"] >= 0 and js["request_id"]


def test_ml_only_and_rules_only_modes(ml):
    r = req("/search?q=<script>alert(1)</script>")
    assert Engine(ml, use_ml=False).inspect(r).action == "block"
    d = Engine(ml, use_rules=False).inspect(r)
    assert d.rule_score == 0 and d.ml_score > 0.5
    assert Engine(None).inspect(req("/search?q=laptop")).action == "allow"       # works without ML (rules only)


def test_latency_budget(engine):
    import time
    engine.inspect(req("/search?q=warmup"))
    t = time.perf_counter()
    for i in range(200):
        engine.inspect(req(f"/search?q=item+{i}&page={i}"))
    avg = (time.perf_counter() - t) / 200 * 1000
    assert avg < 15, f"average inspection {avg:.1f} ms is too slow"


def test_feature_vector_shape_is_stable(ml):
    r = req("/a?b=1")
    text, lex, full = featurize(r, run_rules(r))
    assert len(full) == len(ALL_NAMES) and isinstance(text, str)
    assert np.isfinite(full).all()
    big = req("/a?b=" + "%" * 3000 + "\x00" * 10)
    assert np.isfinite(featurize(big, run_rules(big))[2]).all()


@pytest.mark.parametrize("url", ["/?q=%", "/?q=%zz", "/?%00=%00", "/" + "a" * 5000, "/?q=\ud800" if False else "/?q=é", "/?=&=&&=="])
def test_engine_never_crashes_on_malformed_input(engine, url):
    d = engine.inspect(req(url))
    assert d.action in ("allow", "block")


class _FixedML:
    meta = {}
    def __init__(self, p):
        self.p = p
    def predict_one(self, text, full):
        return {"p_lr": self.p, "p_gb": self.p, "anomaly": 0.0, "p_ml": self.p}


def test_ml_alone_cannot_block_a_request_with_no_data():
    e = Engine(_FixedML(0.7))
    assert e.inspect(req("/")).action == "allow"                    # nothing to inject into
    assert e.inspect(req("/static/app.js")).action == "allow"
    assert e.inspect(req("/search?q=x")).action == "block"          # with data, the (fake) ML verdict stands
    assert e.inspect(req("/", method="POST", body="a=b")).action == "block"
    assert e.inspect(req("/.git/config")).action == "block"         # path attacks are still caught by rules
    assert Engine(_FixedML(0.95)).inspect(req("/")).action == "block"   # ...and a very confident model may still block
