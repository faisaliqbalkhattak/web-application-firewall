"""Decision engine: fuses signature-rule evidence and ML probability into allow / block."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .features import featurize
from .ml import MODEL_PATH, MLLayer
from .request import Request
from .rules import CATEGORIES, RULES, RuleResult, run_rules

STRONG_RULE = 0.85    # a rule score this high blocks on its own

NO_DATA_CAP = 0.45      # a request with no query and no body has nothing to inject into:
NO_DATA_MIN = 0.85      # ML alone may block it only when at least this confident (otherwise its score is capped at NO_DATA_CAP)


def cap_no_data(p: float) -> float:
    return p if p >= NO_DATA_MIN else min(p, NO_DATA_CAP)


PARANOIA = {1: 0.65, 2: 0.50, 3: 0.35}   # score thresholds: relaxed / balanced / strict


@dataclass
class Decision:
    action: str                       # "allow" | "block"
    blocked: bool                     # False in monitor mode even when action == "block"
    score: float
    rule_score: float
    ml_score: float
    anomaly: float
    category: str | None
    category_name: str | None
    matches: list[dict] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ml_detail: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "request_id": self.request_id, "action": self.action, "blocked": self.blocked,
            "score": round(self.score, 4), "rule_score": round(self.rule_score, 4),
            "ml_score": round(self.ml_score, 4), "anomaly": round(self.anomaly, 4),
            "category": self.category, "category_name": self.category_name,
            "matches": self.matches, "reasons": self.reasons, "latency_ms": round(self.latency_ms, 3),
            "ml_detail": {k: round(v, 4) for k, v in self.ml_detail.items()},
        }


class Engine:
    def __init__(self, ml: MLLayer | None = None, mode: str = "block", paranoia: int = 2,
                 use_rules: bool = True, use_ml: bool = True):
        self.ml = ml
        self.mode = mode                  # "block" | "monitor" (detect only)
        self.paranoia = paranoia
        self.use_rules = use_rules
        self.use_ml = use_ml and ml is not None

    # ---------------------------------------------------------------- factory
    @classmethod
    def load(cls, path: Path = MODEL_PATH, **kw) -> "Engine":
        ml = MLLayer.load(path) if Path(path).exists() else None
        return cls(ml, **kw)

    @property
    def threshold(self) -> float:
        return PARANOIA.get(self.paranoia, 0.5)

    @staticmethod
    def fuse(rule_score: float, ml_score: float, use_rules: bool = True, use_ml: bool = True) -> float:
        if use_rules and not use_ml:
            return rule_score
        if use_ml and not use_rules:
            return ml_score
        # ML probability is the base. Rules can only raise it: weak rule evidence averages with the ML
        # score (so a lone weak rule cannot block benign text), strong rule evidence blocks outright.
        s = max(ml_score, 0.5 * (rule_score + ml_score))
        if rule_score >= STRONG_RULE:
            s = max(s, rule_score)
        return s

    # ---------------------------------------------------------------- inspection
    def inspect(self, req: Request) -> Decision:
        t0 = time.perf_counter()
        rr: RuleResult = run_rules(req) if (self.use_rules or self.use_ml) else RuleResult(0, [], {}, 0, None)
        ml = {"p_lr": 0.0, "p_gb": 0.0, "anomaly": 0.0, "p_ml": 0.0}
        if self.use_ml:
            text, _lex, full = featurize(req, rr)
            ml = self.ml.predict_one(text, full)
            if not req.query and not req.body.strip():
                ml["p_ml"] = cap_no_data(ml["p_ml"])
        rule_s = rr.score if self.use_rules else 0.0
        score = self.fuse(rule_s, ml["p_ml"], self.use_rules, self.use_ml)
        is_attack = score >= self.threshold
        category = rr.top_category if (self.use_rules and rr.matches and rule_s >= 0.3) else None
        if category is None and is_attack:
            category = "anomaly"
        reasons = []
        if self.use_rules and rr.matches:
            top = rr.matches[0]
            reasons.append(f"{len(rr.matches)} rule(s) matched; strongest: {top.desc} in {top.location} (weight {top.weight:.2f})")
        if self.use_ml and ml["p_ml"] >= 0.5:
            reasons.append(f"ML ensemble flags request as malicious (p={ml['p_ml']:.2f})")
        if self.use_ml and ml["anomaly"] >= 0.5:
            reasons.append(f"statistically unusual compared with normal traffic (anomaly={ml['anomaly']:.2f})")
        dec = Decision(
            action="block" if is_attack else "allow",
            blocked=is_attack and self.mode == "block",
            score=score, rule_score=rule_s, ml_score=ml["p_ml"], anomaly=ml["anomaly"],
            category=category, category_name=CATEGORIES.get(category, "Anomalous request" if category == "anomaly" else None),
            matches=[m.as_dict() for m in rr.matches[:8]], reasons=reasons, ml_detail=ml,
        )
        dec.latency_ms = (time.perf_counter() - t0) * 1000
        return dec

    def info(self) -> dict:
        return {"mode": self.mode, "paranoia": self.paranoia, "threshold": self.threshold, "rules": len(RULES),
                "ml_loaded": self.ml is not None, "ml_meta": self.ml.meta if self.ml else {}}
