"""FastAPI application: transparent reverse-proxy gateway + dashboard + admin API.

Everything under /__waf/ is the control plane (dashboard, JSON API).
Every other path is *data plane*: the request is inspected and, if allowed, forwarded to the upstream app.
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request as FRequest
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from . import __version__
from .engine import Engine
from .request import Request
from .rules import CATEGORIES, RULES
from .store import EventStore, RateLimiter

STATIC = Path(__file__).parent / "static"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding",
       "upgrade", "host", "content-length", "content-encoding"}
MAX_INSPECT_BODY = 256 * 1024     # bytes of request body examined per request
MAX_BODY = 8 * 1024 * 1024        # requests above this are rejected outright

BLOCK_PAGE = """<!doctype html><html lang=en><meta charset=utf-8><title>Request blocked</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b1020;color:#e6ebff;display:grid;place-items:center;height:100vh;margin:0}}
.c{{max-width:520px;padding:36px;border:1px solid #2b365e;border-radius:16px;background:#121a33;box-shadow:0 20px 60px #0008}}
h1{{margin:0 0 8px;font-size:22px;color:#ff6b81}}code{{background:#0b1020;padding:2px 8px;border-radius:6px;color:#7cf}}p{{color:#9fb0e6;line-height:1.5}}</style>
<div class=c><h1>&#128737; Request blocked by CyberSentinel WAF</h1>
<p>Your request looks like <b>{category}</b> and was stopped before it reached the application.</p>
<p>Reference: <code>{rid}</code> &middot; score <code>{score:.2f}</code></p>
<p>If you believe this is a mistake, contact the site administrator and quote the reference.</p></div></html>"""


class InspectIn(BaseModel):
    method: str = Field("GET", pattern=r"^[A-Za-z]{3,10}$")
    url: str = Field(..., min_length=1, max_length=16384)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field("", max_length=262144)


class ConfigIn(BaseModel):
    mode: str | None = Field(None, pattern="^(block|monitor)$")
    paranoia: int | None = Field(None, ge=1, le=3)


def create_app(engine: Engine | None = None, upstream: str | None = None, store: EventStore | None = None,
               rate_limit: int | None = None, transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    engine = engine or Engine.load(mode=os.getenv("WAF_MODE", "block"), paranoia=int(os.getenv("WAF_PARANOIA", "2")))
    upstream = (upstream or os.getenv("WAF_UPSTREAM", "http://127.0.0.1:9000")).rstrip("/")
    store = store or EventStore()
    limiter = RateLimiter(int(os.getenv("WAF_RATE_LIMIT", "0")) if rate_limit is None else rate_limit)
    admin_token = os.getenv("WAF_ADMIN_TOKEN", "")
    trust_proxy = os.getenv("WAF_TRUST_PROXY", "0") == "1"      # honour X-Forwarded-For only behind a trusted proxy

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.client = httpx.Client(base_url=upstream, timeout=15.0, follow_redirects=False, transport=transport, trust_env=False,
                                        limits=httpx.Limits(max_connections=200, max_keepalive_connections=64))
        yield
        app.state.client.close()

    app = FastAPI(title="CyberSentinel WAF", version=__version__, lifespan=lifespan, docs_url="/__waf/docs", redoc_url=None,
                  openapi_url="/__waf/openapi.json")
    app.state.engine, app.state.store, app.state.upstream = engine, store, upstream

    def _admin(req: FRequest) -> None:
        if admin_token and req.headers.get("x-admin-token") != admin_token:
            raise HTTPException(401, "admin token required")

    # ---------------------------------------------------------------- control plane
    @app.get("/__waf/", include_in_schema=False)
    @app.get("/__waf", include_in_schema=False)
    async def dashboard():
        return FileResponse(STATIC / "index.html")

    @app.get("/__waf/api/health")
    async def health():
        return {"status": "ok", "version": __version__, "upstream": upstream, **engine.info()}

    @app.get("/__waf/api/stats")
    async def stats():
        return {**store.stats(), "config": engine.info()}

    @app.get("/__waf/api/events")
    async def events(limit: int = 100, action: str | None = None):
        return store.recent(min(limit, 500), action)

    @app.post("/__waf/api/events/clear")
    async def clear(req: FRequest):
        _admin(req)
        store.clear()
        return {"cleared": True}

    @app.get("/__waf/api/rules")
    async def rules():
        return {"categories": CATEGORIES,
                "rules": [{"id": r.id, "category": r.category, "weight": r.weight, "desc": r.desc} for r in RULES]}

    @app.get("/__waf/api/config")
    async def get_config():
        return engine.info()

    @app.post("/__waf/api/config")
    async def set_config(cfg: ConfigIn, req: FRequest):
        _admin(req)
        if cfg.mode:
            engine.mode = cfg.mode
        if cfg.paranoia:
            engine.paranoia = cfg.paranoia
        return engine.info()

    @app.post("/__waf/api/inspect")
    async def inspect(body: InspectIn, req: FRequest):
        """Dry-run: analyse a request without forwarding it (used by the Attack Lab and by integrations)."""
        r = Request.from_url(body.method, body.url, body.headers, body.body)
        dec = engine.inspect(r)
        ev = _event(dec, r, req.client.host if req.client else "lab", source="lab")
        store.record(ev)
        return dec.as_dict()

    # ---------------------------------------------------------------- data plane (reverse proxy)
    def _event(dec, r: Request, ip: str, source: str = "gateway") -> dict:
        url = r.path + ("?" + r.query if r.query else "")
        return {"id": dec.request_id, "ip": ip, "method": r.method, "url": url[:300], "action": dec.action,
                "blocked": dec.blocked, "score": round(dec.score, 3), "rule_score": round(dec.rule_score, 3),
                "ml_score": round(dec.ml_score, 3), "category": dec.category, "category_name": dec.category_name,
                "latency_ms": round(dec.latency_ms, 3), "matches": dec.matches[:5], "reasons": dec.reasons,
                "body": (r.body[:200] if r.body else ""), "source": source}

    def _handle(method: str, raw_path: str, query: str, headers: dict, raw_body: bytes, peer: str):
        """Inspect one request and (if allowed) forward it. Runs in a worker thread: scikit-learn / regex work and the
        blocking upstream call must not stall the event loop, and a synchronous httpx client is ~5x faster than the
        async one on Windows' default event loop."""
        xff = headers.get("x-forwarded-for", "")
        ip = (xff.split(",")[0].strip() if (trust_proxy and xff) else peer) or "?"
        if not limiter.allow(ip):
            return JSONResponse({"error": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
        text_body = raw_body[:MAX_INSPECT_BODY].decode("utf-8", errors="replace")
        r = Request(method, raw_path, query, headers, text_body)
        dec = engine.inspect(r)
        store.record(_event(dec, r, ip))
        if dec.blocked:
            page = BLOCK_PAGE.format(category=dec.category_name or "a malicious request", rid=dec.request_id, score=dec.score)
            return HTMLResponse(page, status_code=403, headers={"X-WAF-Action": "blocked", "X-WAF-Request-ID": dec.request_id})
        fwd = {k: v for k, v in headers.items() if k.lower() not in HOP and k.lower() != "x-forwarded-for"}
        fwd["x-forwarded-for"] = f"{xff}, {peer}" if xff else peer
        fwd["x-waf-request-id"] = dec.request_id
        target = raw_path + ("?" + query if query else "")
        try:
            up = app.state.client.request(method, target, content=raw_body, headers=fwd)
        except httpx.HTTPError:
            return JSONResponse({"error": "upstream unavailable", "upstream": upstream}, status_code=502)
        resp = Response(content=up.content, status_code=up.status_code)
        for k, v in up.headers.multi_items():        # multi_items keeps repeated Set-Cookie headers intact
            if k.lower() not in HOP:
                resp.headers.append(k, v)
        resp.headers["X-WAF-Action"] = "monitored-attack" if dec.action == "block" else "allowed"
        resp.headers["X-WAF-Score"] = f"{dec.score:.3f}"
        resp.headers["X-WAF-Request-ID"] = dec.request_id
        return resp

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"], include_in_schema=False)
    async def gateway(path: str, request: FRequest):
        raw_body = await request.body()
        if len(raw_body) > MAX_BODY:
            return JSONResponse({"error": "payload too large"}, status_code=413)
        raw_path = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1").split("?", 1)[0]
        query = request.scope.get("query_string", b"").decode("latin-1")
        peer = request.client.host if request.client else "?"
        return await run_in_threadpool(_handle, request.method, raw_path, query, dict(request.headers), raw_body, peer)

    return app


def app_factory() -> FastAPI:   # uvicorn --factory waf.api:app_factory
    return create_app()
