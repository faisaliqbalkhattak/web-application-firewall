"""ShopDemo - a small web shop that is *deliberately vulnerable*. It is the application the WAF protects
in the demo and in the end-to-end evaluation. NEVER expose it to a network: it binds to 127.0.0.1 only.

Whenever an attack actually works against the application the response carries an HTML comment
``<!--EXPLOITED:<type>-->`` so the evaluation can measure real exploit success with and without the WAF.
Dangerous sinks (shell, outbound fetch, XML entity resolution) are *simulated* - nothing is executed.
"""
from __future__ import annotations

import ast
import operator
import re
import sqlite3
import threading
from html import escape
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

BASE = Path(__file__).parent
PUBLIC = BASE / "public"
app = FastAPI(title="ShopDemo (vulnerable on purpose)", docs_url=None, redoc_url=None)

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE products(id INTEGER, name TEXT, price REAL);
INSERT INTO products VALUES (1,'Laptop Pro 14',999.0),(2,'Wireless Mouse',19.5),(3,'Mechanical Keyboard',79.0),
 (4,'USB-C Hub',34.9),(5,'Noise-Cancelling Headphones',199.0),(6,'Select Series Backpack',59.0);
CREATE TABLE users(username TEXT, password TEXT);
INSERT INTO users VALUES ('admin','s3cr3t-HASH-7f3a'),('alice','alice-pw-123'),('bob','bob-pw-456');
""")
COMMENTS: list[str] = []
_LOCK = threading.Lock()


def dbq(sql: str, params: tuple = ()) -> list:
    """Run a query under a lock (one shared in-memory connection, many worker threads)."""
    with _LOCK:
        return db.execute(sql, params).fetchall()

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>ShopDemo</title>
<style>body{{font-family:system-ui;max-width:760px;margin:30px auto;padding:0 16px;color:#223}}nav a{{margin-right:14px}}
input,button{{padding:6px 10px;margin:3px 0}}.p{{border:1px solid #ddd;padding:8px 12px;margin:6px 0;border-radius:8px}}</style></head>
<body><h2>&#128717; ShopDemo</h2><nav><a href=/>Home</a><a href=/products>Products</a><a href=/comments>Reviews</a></nav><hr>{body}</body></html>"""


def page(body: str, tag: str = "") -> HTMLResponse:
    return HTMLResponse(PAGE.format(body=body) + (f"<!--EXPLOITED:{tag}-->" if tag else ""))


@app.get("/", response_class=HTMLResponse)
def home():
    return page("""<p>Welcome! Try the forms below.</p>
<form action=/search>Search: <input name=q><button>Go</button></form>
<form action=/product>Product id: <input name=id value=1><button>View</button></form>
<form method=post action=/login>Login: <input name=username placeholder=username>
<input name=password type=password placeholder=password><button>Sign in</button></form>
<form method=post action=/comment>Review: <input name=text><button>Post</button></form>""")


@app.get("/products")
def products():
    rows = dbq("SELECT id,name,price FROM products")
    return page("".join(f"<div class=p><a href='/product?id={i}'>{escape(n)}</a> - ${p:.2f}</div>" for i, n, p in rows))


@app.get("/search")
def search(q: str = ""):
    rows = dbq("SELECT id,name,price FROM products WHERE name LIKE ?", (f"%{q}%",))
    items = "".join(f"<div class=p>{escape(n)} - ${p:.2f}</div>" for _, n, p in rows)
    tag = "xss" if re.search(r"<\s*script|<[^>]+\bon\w+\s*=|javascript:|<\s*(svg|iframe|img)\b", q, re.I) else ""
    return page(f"<h3>Results for: {q}</h3>{items or '<p>No results.</p>'}", tag)   # VULN: reflected XSS


@app.get("/product")
def product(id: str = "1"):
    try:
        rows = dbq(f"SELECT id,name,price FROM products WHERE id = {id}")   # VULN: SQL injection
    except sqlite3.Error as e:
        return HTMLResponse(f"<pre>SQL error: {escape(str(e))}</pre>", status_code=500)
    html = "".join(f"<div class=p><b>{escape(str(n))}</b> - {escape(str(p))}</div>" for _, n, p in rows)
    leaked = any("s3cr3t" in str(r) or "alice-pw" in str(r) or "sqlite_master" in id.lower() for r in rows) or \
        (len(rows) > 1 and not id.strip().isdigit())
    return page(html or "<p>Not found</p>", "sqli_union" if leaked else "")


@app.post("/login")
async def login(request: Request):
    form = dict((await request.form()).items())
    u, p = str(form.get("username", "")), str(form.get("password", ""))
    try:
        found = dbq(f"SELECT username FROM users WHERE username='{u}' AND password='{p}'")
        row = found[0] if found else None   # VULN: SQLi
    except sqlite3.Error as e:
        return HTMLResponse(f"<pre>SQL error: {escape(str(e))}</pre>", status_code=500)
    if row:
        legit = any(u == a and p == b for a, b in dbq("SELECT username,password FROM users"))
        return page(f"<p>Welcome {escape(row[0])}!</p>", "" if legit else "sqli_login")
    return HTMLResponse("<p>Invalid credentials</p>", status_code=401)


@app.post("/api/login")
async def api_login(request: Request):
    try:
        data = await request.json()
    except ValueError:
        return JSONResponse({"error": "bad json"}, status_code=400)
    u, p = data.get("username"), data.get("password")
    if isinstance(p, dict) or isinstance(u, dict):          # VULN: NoSQL operator injection ({"$ne": null})
        return JSONResponse({"ok": True, "user": "admin", "_note": "<!--EXPLOITED:nosql-->"})
    ok = dbq("SELECT 1 FROM users WHERE username=? AND password=?", (str(u), str(p)))
    return JSONResponse({"ok": bool(ok), "user": u if ok else None}, status_code=200 if ok else 401)


@app.post("/comment")
async def comment(request: Request):
    form = dict((await request.form()).items())
    COMMENTS.append(str(form.get("text", "")))
    COMMENTS[:] = COMMENTS[-50:]
    return RedirectResponse("/comments", status_code=303)


@app.get("/comments")
def comments():
    joined = "".join(f"<div class=p>{c}</div>" for c in COMMENTS)       # VULN: stored XSS
    tag = "xss_stored" if re.search(r"<\s*script|<[^>]+\bon\w+\s*=|javascript:", joined, re.I) else ""
    return page(joined or "<p>No reviews yet.</p>", tag)


@app.get("/files")
def files(name: str = "readme.txt"):
    target = (PUBLIC / name)                                              # VULN: path traversal
    try:
        if BASE.resolve() not in target.resolve().parents:   # demo safety: never read outside the demo folder
            return PlainTextResponse("not found", status_code=404)
        text = target.read_text(errors="replace")
    except (OSError, ValueError):
        return PlainTextResponse("not found", status_code=404)
    leaked = "SECRET-FILE-CONTENT" in text or "root:" in text
    return PlainTextResponse(text + ("\n<!--EXPLOITED:path_traversal-->" if leaked else ""))


@app.get("/ping")
def ping(host: str = "localhost"):
    out = f"PING {host}: 64 bytes, time=0.04 ms"
    sim = re.search(r"[;|&`\n]|\$\(|&&", host)                            # VULN: command injection (simulated)
    return PlainTextResponse(out + (f"\n[simulated shell executed: {host}]\n<!--EXPLOITED:cmd_injection-->" if sim else ""))


@app.get("/fetch")
def fetch(url: str = ""):
    internal = re.search(r"(?:127\.|localhost|169\.254|0\.0\.0\.0|\[::|10\.\d+\.|192\.168\.|metadata)", url, re.I)  # VULN: SSRF (simulated)
    return PlainTextResponse(f"fetched {url}" + ("\n[simulated: internal resource returned]\n<!--EXPLOITED:ssrf-->" if internal else ""))


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


def _calc(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_calc(node.left), _calc(node.right))
    raise ValueError


@app.get("/greet")
def greet(name: str = "guest"):
    def sub(m):
        try:
            return str(_calc(ast.parse(m.group(1).strip(), mode="eval").body))      # VULN: template injection (arithmetic only)
        except Exception:
            return m.group(0)
    out = re.sub(r"\{\{(.*?)\}\}", sub, name)
    tag = "ssti" if out != name else ""
    return page(f"<p>Hello, {escape(out)}!</p>", tag)


@app.post("/xml")
async def xml(request: Request):
    body = (await request.body()).decode("utf-8", "replace")
    leaked = re.search(r"<!ENTITY[^>]+SYSTEM", body, re.I)                  # VULN: XXE (simulated)
    return PlainTextResponse("parsed ok" + ("\nroot:x:0:0:root:/root:/bin/bash\n<!--EXPLOITED:xxe-->" if leaked else ""))


@app.get("/log")
def log(msg: str = ""):
    hit = re.search(r"\$\{\s*(?:jndi|\$\{|lower|upper|::-)", msg, re.I)       # VULN: Log4Shell-style lookup (simulated)
    return PlainTextResponse("logged" + ("\n[simulated: JNDI lookup performed]\n<!--EXPLOITED:log4shell-->" if hit else ""))


@app.get("/redirect")
def redirect(to: str = "/"):
    split = re.search(r"[\r\n]", to)                                         # VULN: CRLF / header injection (simulated)
    return PlainTextResponse("redirecting" + ("\n[simulated: injected header written]\n<!--EXPLOITED:crlf-->" if split else ""))


@app.post("/api/deserialize")
async def deserialize(request: Request):
    body = (await request.body()).decode("utf-8", "replace")
    hit = re.search(r"rO0AB|O:\d+:\"|!!python|__reduce__|\$type", body)    # VULN: insecure deserialisation (simulated)
    return PlainTextResponse("ok" + ("\n<!--EXPLOITED:deserialization-->" if hit else ""))


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
