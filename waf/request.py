"""Request model, normalisation (anti-evasion decoding) and CSIC-2010 dataset parsing."""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote, unquote_plus

MAX_FIELD = 16_384  # characters inspected per field; protects the WAF itself from huge inputs

_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_WS_RE = re.compile(r"\s+")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_PCT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
_SEG_RE = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9]{1,5})?$")


def split_url(url: str) -> tuple[str, str]:
    """Return (path, query) without ever raising on malformed (attacker-supplied) URLs."""
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/?#]*", "", url) if "://" in url[:12] else url
    path, _, query = url.partition("?")
    return path or "/", query


@dataclass
class Request:
    method: str = "GET"
    path: str = "/"
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    @classmethod
    def from_url(cls, method: str, url: str, headers: dict | None = None, body: str = "") -> "Request":
        path, query = split_url(url)
        return cls(method.upper(), path, query, dict(headers or {}), body or "")

    # -- convenience -------------------------------------------------
    @property
    def content_type(self) -> str:
        for k, v in self.headers.items():
            if k.lower() == "content-type":
                return v.lower()
        return ""


def decode_layers(s: str, max_rounds: int = 4) -> tuple[str, int]:
    """Repeatedly decode URL / HTML / unicode escapes. Returns (decoded, layers_removed)."""
    s = s[:MAX_FIELD]
    layers = 0
    for i in range(max_rounds):
        prev = s
        s = _PCT_U_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
        if i == 0:
            s = unquote_plus(s) if "%" in s or "+" in s else s      # '+' means space only in the first (wire) layer
        elif "%" in s:
            s = unquote(s)
        s = _HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
        s = _UNI_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
        if "&" in s:
            s = html.unescape(s)
        if s == prev:
            break
        layers += 1
    return s.replace("\x00", ""), layers


def canonical(s: str) -> str:
    """Lower-case, strip SQL comments, collapse whitespace - the form rules match against."""
    s = _COMMENT_RE.sub(" ", s)
    s = s.replace("\x00", "").lower()
    return _WS_RE.sub(" ", s).strip()


def _flatten_json(obj, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _flatten_json(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _flatten_json(v, out)
    elif obj is not None:
        out.append(str(obj))


def extract_fields(req: Request) -> list[tuple[str, str]]:
    """Return (location, raw_value) pairs: every value a client controls."""
    fields: list[tuple[str, str]] = []
    fields.append(("path", req.path))
    if req.query:
        for part in re.split(r"&", req.query):
            if part:
                k, _, v = part.partition("=")
                fields.append(("query", k))
                fields.append(("query", v))
    body = req.body or ""
    if body and body.strip().lower() != "null":
        ct = req.content_type
        if "json" in ct or body.lstrip().startswith(("{", "[")):
            try:
                items: list[str] = []
                _flatten_json(json.loads(body), items)
                fields.extend(("body", i) for i in items)
                fields.append(("body:json", body))     # whole document too: some attacks span keys (__proto__ / constructor.prototype)
            except ValueError:
                fields.append(("body", body))
        elif "xml" in ct or body.lstrip().startswith("<"):
            fields.append(("body:xml", body))
        elif "=" in body and "\n" not in body[:200]:
            for part in re.split(r"&", body):
                if part:
                    k, _, v = part.partition("=")
                    fields.append(("body", k))
                    fields.append(("body", v))
        else:
            fields.append(("body", body))
    for name, value in req.headers.items():
        low = name.lower()
        if low in {"user-agent", "referer", "cookie", "x-forwarded-for", "x-api-version", "origin", "accept-language"} \
                or low.startswith("x-"):
            fields.append((f"header:{low}", value))
    return fields


def path_shape(path: str) -> str:
    """Generalise a URL path so ML does not memorise site-specific names ('/shop/item.jsp' -> '/seg/seg')."""
    out = []
    for seg in path.split("/"):
        if not seg:
            continue
        out.append("seg" if _SEG_RE.match(seg) else seg)
    return "/" + "/".join(out)


# ---------------------------------------------------------------------------------------
# CSIC 2010 HTTP dataset parser (labelled normal / anomalous traffic)
# ---------------------------------------------------------------------------------------
def iter_csic(path: str | Path) -> Iterator[tuple[int, str, Request]]:
    """Yield (id, label, Request) from a CSIC-2010 text file. label is 'Valid' or 'Attack'."""
    cur_id, label, lines, in_block = None, None, [], False
    with open(path, "r", encoding="latin-1") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if line.startswith("Start - Id:"):
                cur_id, label, lines, in_block = int(line.split(":")[1]), None, [], True
            elif line.startswith("End - Id:"):
                if in_block and lines:
                    req = _parse_csic_block(lines)
                    if req is not None:
                        yield cur_id, label or "Valid", req
                in_block = False
            elif in_block:
                if line.startswith("class:") and not lines:
                    label = line.split(":", 1)[1].strip()
                else:
                    lines.append(line)


def _parse_csic_block(lines: list[str]) -> Request | None:
    first = lines[0].split(" ")
    if len(first) < 2:
        return None
    method, url = first[0], first[1]
    headers: dict[str, str] = {}
    i = 1
    while i < len(lines) and lines[i] != "":
        k, _, v = lines[i].partition(":")
        headers[k.strip()] = v.strip()
        i += 1
    body = "\n".join(lines[i + 1:]).strip()
    if body.lower() == "null":
        body = ""
    # CSIC logs absolute URLs with raw (partially encoded) query strings
    path, query = split_url(url)
    return Request(method, path, query, headers, body)
