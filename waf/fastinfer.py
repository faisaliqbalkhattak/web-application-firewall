"""Low-latency single-request inference.

scikit-learn tree ensembles carry 10-20 ms of fixed overhead per `predict` call (thread pools, validation),
which would dominate the WAF's latency budget. These classes copy the fitted trees into plain Python lists and
walk them directly: ~0.3-1 ms per request, numerically identical to scikit-learn (verified in tests/test_ml.py).
"""
from __future__ import annotations

import math

import numpy as np

_EULER = 0.5772156649015329


class FastHGB:
    """Single-row predict_proba for a fitted binary HistGradientBoostingClassifier."""

    def __init__(self, gb):
        self.baseline = float(np.asarray(gb._baseline_prediction).ravel()[0])
        self.trees = []
        for it in gb._predictors:
            nodes = it[0].nodes
            self.trees.append((
                nodes["is_leaf"].astype(bool).tolist(), nodes["feature_idx"].tolist(), nodes["num_threshold"].tolist(),
                nodes["left"].tolist(), nodes["right"].tolist(), nodes["value"].tolist(),
                nodes["missing_go_to_left"].astype(bool).tolist()))

    def proba1(self, x) -> float:
        raw = self.baseline
        for leaf, feat, thr, left, right, val, mgl in self.trees:
            n = 0
            while not leaf[n]:
                v = x[feat[n]]
                if v != v:                     # NaN
                    n = left[n] if mgl[n] else right[n]
                else:
                    n = left[n] if v <= thr[n] else right[n]
            raw += val[n]
        return 1.0 / (1.0 + math.exp(-raw))


def _c(n: float) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + _EULER) - 2.0 * (n - 1.0) / n


class FastIso:
    """Single-row score_samples (negated, i.e. higher = more anomalous) for a fitted IsolationForest."""

    def __init__(self, iso):
        self.trees = []
        for est, feats in zip(iso.estimators_, iso.estimators_features_):
            t = est.tree_
            leaf_extra = [_c(n) for n in t.n_node_samples]
            self.trees.append((t.children_left.tolist(), t.children_right.tolist(), t.feature.tolist(),
                               t.threshold.tolist(), leaf_extra, list(map(int, feats))))
        self.norm = _c(iso.max_samples_)

    def raw1(self, x) -> float:
        total = 0.0
        for left, right, feat, thr, extra, feats in self.trees:
            n, d = 0, 0
            while left[n] != -1:
                n = left[n] if x[feats[feat[n]]] <= thr[n] else right[n]
                d += 1
            total += d + extra[n]
        return 2.0 ** (-(total / len(self.trees)) / self.norm)
