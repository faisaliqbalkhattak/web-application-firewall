"""Feature extraction for the ML layer: a text view (for char n-grams) and a numeric view."""
from __future__ import annotations

import math
import re
from collections import Counter

import numpy as np

from .request import Request, decode_layers, extract_fields, path_shape
from .rules import CATEGORIES, RuleResult

CAT_NAMES = list(CATEGORIES)
SPECIALS = "'\"<>;|&$`(){}[]\\/=%:@!*#^~?+-,."
_RUN_RE = re.compile(r"(.)\1{7,}", re.S)

# lexical numeric features (no rule information) - also used by the anomaly detector
LEX_NAMES = (
    ["len_total", "n_fields", "max_val_len", "mean_val_len", "n_params", "path_len", "path_depth", "query_len", "body_len",
     "is_post", "is_get", "entropy", "bigram_entropy", "alpha_ratio", "digit_ratio", "upper_ratio", "space_ratio",
     "special_ratio", "nonascii_ratio", "layers", "has_null", "distinct_specials", "max_run", "dotdot_count",
     "pct_count", "kw_sql", "kw_script", "kw_cmd", "max_key_len"]
    + [f"sp_{i}" for i in range(len(SPECIALS))]
)
RULE_NAMES = ["rule_score", "rule_count", "rule_max"] + [f"cat_{c}" for c in CAT_NAMES]
ALL_NAMES = LEX_NAMES + RULE_NAMES

_KW_SQL = re.compile(r"\b(select|union|insert|update|delete|drop|where|from|or|and|having|sleep|exec)\b")
_KW_SCRIPT = re.compile(r"(script|alert|onerror|onload|javascript|document|eval|iframe|svg)")
_KW_CMD = re.compile(r"\b(cat|ls|whoami|id|wget|curl|bash|sh|cmd|powershell|ping|nc|echo)\b")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _bigram_entropy(s: str) -> float:
    if len(s) < 2:
        return 0.0
    grams = Counter(s[i:i + 2] for i in range(len(s) - 1))
    n = sum(grams.values())
    return -sum(c / n * math.log2(c / n) for c in grams.values())


def decoded_fields(req: Request) -> tuple[list[tuple[str, str]], int, bool]:
    """Decoded (location, value) pairs for query/body/path plus max layers and null-byte flag."""
    out, layers, has_null = [], 0, False
    for loc, raw in extract_fields(req):
        if loc.startswith("header:") or loc == "body:json":
            continue
        if "%00" in raw or "\x00" in raw:
            has_null = True
        dec, n = decode_layers(raw)
        layers = max(layers, n)
        out.append((loc, dec))
    return out, layers, has_null


def ml_text(req: Request, fields=None) -> str:
    """Text the char-n-gram model sees: path *shape* + decoded keys/values (site-specific path names removed)."""
    if fields is None:
        fields, _, _ = decoded_fields(req)
    parts = [req.method.lower(), path_shape(req.path)]
    for loc, dec in fields:
        if loc == "path":
            continue
        parts.append(dec.lower()[:600])
    return " | ".join(parts)[:2500]


def lexical_vector(req: Request, fields, layers: int, has_null: bool) -> list[float]:
    vals = [d for loc, d in fields if loc != "path"]
    joined = " ".join(vals)
    low = joined.lower()
    n = max(len(joined), 1)
    lens = [len(v) for v in vals] or [0]
    keys = [d for loc, d in fields if loc in ("query", "body")][::2]
    sp_counts = [joined.count(c) for c in SPECIALS]
    v = [
        len(joined), len(vals), max(lens), float(np.mean(lens)), req.query.count("&") + (1 if req.query else 0),
        len(req.path), req.path.count("/"), len(req.query), len(req.body),
        1.0 if req.method == "POST" else 0.0, 1.0 if req.method == "GET" else 0.0,
        _entropy(joined), _bigram_entropy(joined),
        sum(c.isalpha() for c in joined) / n, sum(c.isdigit() for c in joined) / n,
        sum(c.isupper() for c in joined) / n, sum(c.isspace() for c in joined) / n,
        sum(c in SPECIALS for c in joined) / n, sum(ord(c) > 127 for c in joined) / n,
        float(layers), 1.0 if has_null else 0.0, float(sum(1 for c in sp_counts if c)),
        float(max((len(m.group(0)) for m in _RUN_RE.finditer(joined)), default=0)),
        float(low.count("../") + low.count("..\\")),
        float(req.query.count("%") + req.body.count("%")),
        float(len(_KW_SQL.findall(low))), float(len(_KW_SCRIPT.findall(low))), float(len(_KW_CMD.findall(low))),
        float(max((len(k) for k in keys), default=0)),
    ]
    return v + [float(c) for c in sp_counts]


def rule_vector(rr: RuleResult) -> list[float]:
    return [rr.score, float(len(rr.matches)), max((m.weight for m in rr.matches), default=0.0)] + \
           [rr.category_scores.get(c, 0.0) for c in CAT_NAMES]


def featurize(req: Request, rr: RuleResult) -> tuple[str, np.ndarray, np.ndarray]:
    """Returns (text, lexical_vector, full_vector)."""
    fields, layers, has_null = decoded_fields(req)
    lex = np.asarray(lexical_vector(req, fields, layers, has_null), dtype=np.float64)
    full = np.concatenate([lex, np.asarray(rule_vector(rr), dtype=np.float64)])
    return ml_text(req, fields), lex, full
