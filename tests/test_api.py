"""Gateway behaviour, tested end-to-end in-process with a mock upstream (no sockets needed)."""
import httpx
import pytest
from fastapi.testclient import TestClient

from waf.api import create_app
from waf.engine import Engine
from waf.store import EventStore


def upstream_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/cookies":
        return httpx.Response(200, headers=[("set-cookie", "a=1"), ("set-cookie", "b=2")], text="ok")
    if request.url.path == "/echo":
        return httpx.Response(200, json={"method": request.method, "query": request.url.query.decode(), "body": request.content.decode(),
                                         "xff": request.headers.get("x-forwarded-for"), "rid": request.headers.get("x-waf-request-id")})
    if request.url.path == "/boom":
        raise httpx.ConnectError("down")
    return httpx.Response(200, text="<html>shop</html>")


@pytest.fixture()
def client(ml):
    app = create_app(Engine(ml, mode="block"), upstream="http://shop.test", store=EventStore(log_path=None), rate_limit=0,
                     transport=httpx.MockTransport(upstream_handler))
    with TestClient(app) as c:
        yield c


def test_benign_request_is_proxied(client):
    r = client.get("/search?q=laptop")
    assert r.status_code == 200 and "shop" in r.text
    assert r.headers["x-waf-action"] == "allowed" and "x-waf-request-id" in r.headers


def test_attack_is_blocked_with_reference_page(client):
    r = client.get("/search", params={"q": "1' UNION SELECT user,pass FROM users--"})
    assert r.status_code == 403 and "blocked" in r.text.lower() and r.headers["x-waf-action"] == "blocked"
    assert r.headers["x-waf-request-id"] in r.text


def test_blocked_request_never_reaches_upstream(ml):
    seen = []
    def handler(req):
        seen.append(str(req.url)); return httpx.Response(200, text="x")
    app = create_app(Engine(ml), upstream="http://shop.test", store=EventStore(log_path=None), rate_limit=0, transport=httpx.MockTransport(handler))
    with TestClient(app) as c:
        c.get("/p?q=<script>alert(1)</script>")
        c.get("/p?q=fine")
    assert len(seen) == 1 and "fine" in seen[0]


def test_post_body_and_headers_forwarded_intact(client):
    r = client.post("/echo?x=1", content=b"name=alice&note=hello", headers={"content-type": "application/x-www-form-urlencoded", "x-forwarded-for": "9.9.9.9"})
    j = r.json()
    assert j["method"] == "POST" and j["body"] == "name=alice&note=hello" and j["query"] == "x=1"
    assert j["xff"].startswith("9.9.9.9") and j["rid"]


def test_attack_in_post_body_and_json_blocked(client):
    assert client.post("/login", data={"u": "admin", "p": "' OR '1'='1"}).status_code == 403
    assert client.post("/api/login", json={"u": "a", "p": {"$ne": None}}).status_code == 403


def test_attack_in_header_blocked(client):
    assert client.get("/", headers={"User-Agent": "sqlmap/1.7"}).status_code == 403


def test_multiple_set_cookie_headers_preserved(client):
    r = client.get("/cookies")
    assert r.headers.get_list("set-cookie") == ["a=1", "b=2"]


def test_upstream_down_gives_502(client):
    assert client.get("/boom").status_code == 502


def test_monitor_mode_forwards_but_records_attack(ml):
    app = create_app(Engine(ml, mode="monitor"), upstream="http://shop.test", store=EventStore(log_path=None), rate_limit=0,
                     transport=httpx.MockTransport(upstream_handler))
    with TestClient(app) as c:
        r = c.get("/search?q=<script>alert(1)</script>")
        assert r.status_code == 200 and r.headers["x-waf-action"] == "monitored-attack"
        s = c.get("/__waf/api/stats").json()
        assert s["monitored"] == 1 and s["blocked"] == 0


def test_stats_and_events_api(client):
    client.get("/search?q=laptop")
    client.get("/search?q=<script>alert(1)</script>")
    s = client.get("/__waf/api/stats").json()
    assert s["total"] == 2 and s["blocked"] == 1 and s["allowed"] == 1 and "xss" in s["categories"]
    assert len(s["timeline"]) > 10 and s["latency_avg_ms"] > 0
    ev = client.get("/__waf/api/events?action=block").json()
    assert len(ev) == 1 and ev[0]["category"] == "xss" and ev[0]["matches"]
    assert client.get("/__waf/api/events?limit=1").json()[0]["id"]


def test_inspect_endpoint_is_a_dry_run(client):
    r = client.post("/__waf/api/inspect", json={"method": "GET", "url": "/p?q=%27%20OR%201%3D1--"})
    j = r.json()
    assert j["action"] == "block" and j["category"] == "sqli" and j["matches"]
    ok = client.post("/__waf/api/inspect", json={"method": "GET", "url": "/p?q=hello"}).json()
    assert ok["action"] == "allow"


def test_inspect_validation(client):
    assert client.post("/__waf/api/inspect", json={"method": "G", "url": "/x"}).status_code == 422
    assert client.post("/__waf/api/inspect", json={"url": ""}).status_code == 422


def test_config_can_be_changed_at_runtime(client):
    assert client.post("/__waf/api/config", json={"mode": "monitor", "paranoia": 3}).json()["mode"] == "monitor"
    assert client.get("/__waf/api/config").json()["paranoia"] == 3
    assert client.post("/__waf/api/config", json={"mode": "bogus"}).status_code == 422
    client.post("/__waf/api/config", json={"mode": "block", "paranoia": 2})


def test_admin_token_protects_config(ml, monkeypatch):
    monkeypatch.setenv("WAF_ADMIN_TOKEN", "s3cret")
    app = create_app(Engine(ml), upstream="http://shop.test", store=EventStore(log_path=None), transport=httpx.MockTransport(upstream_handler))
    with TestClient(app) as c:
        assert c.post("/__waf/api/config", json={"mode": "monitor"}).status_code == 401
        assert c.post("/__waf/api/config", json={"mode": "monitor"}, headers={"x-admin-token": "s3cret"}).status_code == 200
        assert c.post("/__waf/api/events/clear").status_code == 401


def test_rate_limit(ml):
    app = create_app(Engine(ml), upstream="http://shop.test", store=EventStore(log_path=None), rate_limit=5, transport=httpx.MockTransport(upstream_handler))
    with TestClient(app) as c:
        codes = [c.get("/search?q=a").status_code for _ in range(8)]
    assert codes[:5] == [200] * 5 and set(codes[5:]) == {429}


def test_dashboard_and_rules_endpoints(client):
    d = client.get("/__waf/")
    assert d.status_code == 200 and "CyberSentinel" in d.text
    rules = client.get("/__waf/api/rules").json()
    assert len(rules["rules"]) >= 100 and "sqli" in rules["categories"]
    assert client.get("/__waf/api/health").json()["status"] == "ok"
    assert client.get("/__waf/docs").status_code == 200


def test_oversized_body_rejected(client):
    r = client.post("/echo", content=b"a" * (9 * 1024 * 1024))
    assert r.status_code == 413


def test_clear_events(client):
    client.get("/search?q=<script>1</script>")
    assert client.post("/__waf/api/events/clear").json()["cleared"]
    assert client.get("/__waf/api/stats").json()["total"] == 0
