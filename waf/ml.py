"""Machine-learning layer: char n-gram logistic regression + gradient boosting on numeric/rule features +
an isolation-forest novelty detector trained on benign traffic only."""
from __future__ import annotations

import bisect
import time
from pathlib import Path

import joblib
import numpy as np
from joblib import Parallel, delayed
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from .fastinfer import FastHGB, FastIso
from .features import ALL_NAMES, LEX_NAMES, featurize
from .request import Request
from .rules import run_rules

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "waf_model.joblib"


def _featurize_chunk(reqs: list[Request]):
    texts, full = [], []
    for r in reqs:
        t, _lex, f = featurize(r, run_rules(r))
        texts.append(t)
        full.append(f)
    return texts, np.vstack(full)


def featurize_many(reqs: list[Request], n_jobs: int = -1) -> tuple[list[str], np.ndarray]:
    """Parallel feature extraction (rules + lexical) for a list of requests."""
    if len(reqs) < 2000:
        return _featurize_chunk(reqs)
    size = max(500, len(reqs) // 48)
    chunks = [reqs[i:i + size] for i in range(0, len(reqs), size)]
    res = Parallel(n_jobs=n_jobs)(delayed(_featurize_chunk)(c) for c in chunks)
    texts = [t for ts, _ in res for t in ts]
    return texts, np.vstack([m for _, m in res])


class MLLayer:
    W_LR, W_GB, W_AN = 0.45, 0.45, 0.10

    def __init__(self):
        self.vec: TfidfVectorizer | None = None
        self.lr: LogisticRegression | None = None
        self.gb: HistGradientBoostingClassifier | None = None
        self.iso: IsolationForest | None = None
        self.iso_ref: np.ndarray | None = None
        self.meta: dict = {}

    # ---------------------------------------------------------------- training
    def fit(self, reqs: list[Request], y: np.ndarray, log=print, weights: np.ndarray | None = None) -> "MLLayer":
        y = np.asarray(y)
        t0 = time.time()
        log(f"[ml] featurising {len(reqs):,} requests ...")
        texts, X = featurize_many(reqs)
        log(f"[ml] features done in {time.time() - t0:.1f}s; fitting TF-IDF + logistic regression")
        self.vec = TfidfVectorizer(analyzer="char", ngram_range=(2, 5), max_features=250_000, sublinear_tf=True,
                                   min_df=3, dtype=np.float32, lowercase=False)
        Xt = self.vec.fit_transform(texts)
        self.lr = LogisticRegression(C=8.0, max_iter=400, solver="liblinear", class_weight="balanced")
        self.lr.fit(Xt, y, sample_weight=weights)
        log("[ml] fitting gradient boosting on lexical + rule features")
        self.gb = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0,
                                                 early_stopping=True, validation_fraction=0.1, random_state=42)
        self.gb.fit(X, y, sample_weight=weights)
        log("[ml] fitting isolation forest on benign-only lexical features")
        n_lex = len(LEX_NAMES)
        benign = X[y == 0][:, :n_lex]
        self.iso = IsolationForest(n_estimators=200, max_samples=4096, contamination="auto", random_state=42, n_jobs=-1)
        self.iso.fit(benign)
        raw = -self.iso.score_samples(benign)
        self.iso_ref = np.sort(raw)
        self.meta = {"n_train": int(len(y)), "n_attack": int(y.sum()), "n_features": len(ALL_NAMES),
                     "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "train_seconds": round(time.time() - t0, 1)}
        return self

    # ---------------------------------------------------------------- inference
    def _anomaly(self, lex: np.ndarray) -> np.ndarray:
        raw = -self.iso.score_samples(lex)
        pct = np.searchsorted(self.iso_ref, raw) / len(self.iso_ref)
        return np.clip((pct - 0.97) / 0.03, 0.0, 1.0)

    def predict_arrays(self, texts: list[str], X: np.ndarray) -> dict[str, np.ndarray]:
        p_lr = self.lr.predict_proba(self.vec.transform(texts))[:, 1]
        p_gb = self.gb.predict_proba(X)[:, 1]
        an = self._anomaly(X[:, :len(LEX_NAMES)])
        p_ml = self.W_LR * p_lr + self.W_GB * p_gb + self.W_AN * an
        # a confident model must not be diluted by the (weak) anomaly term
        p_ml = np.maximum(p_ml, np.minimum(p_lr, p_gb) * 0.98)
        return {"p_lr": p_lr, "p_gb": p_gb, "anomaly": an, "p_ml": np.clip(p_ml, 0, 1)}

    def prepare(self) -> "MLLayer":
        """Compile the tree ensembles for low-latency single-request inference."""
        self._fgb = FastHGB(self.gb)
        self._fiso = FastIso(self.iso)
        self._iso_ref_list = self.iso_ref.tolist()
        self._n_lex = len(LEX_NAMES)
        return self

    def predict_one(self, text: str, full: np.ndarray) -> dict[str, float]:
        if getattr(self, "_fgb", None) is None:
            self.prepare()
        p_lr = float(self.lr.predict_proba(self.vec.transform([text]))[0, 1])
        x = full.tolist()
        p_gb = self._fgb.proba1(x)
        pct = bisect.bisect_left(self._iso_ref_list, self._fiso.raw1(x)) / len(self._iso_ref_list)
        an = min(1.0, max(0.0, (pct - 0.97) / 0.03))
        p_ml = self.W_LR * p_lr + self.W_GB * p_gb + self.W_AN * an
        p_ml = max(p_ml, min(p_lr, p_gb) * 0.98)
        return {"p_lr": p_lr, "p_gb": p_gb, "anomaly": an, "p_ml": min(1.0, max(0.0, p_ml))}

    def __getstate__(self):
        d = dict(self.__dict__)
        for k in ("_fgb", "_fiso", "_iso_ref_list", "_n_lex"):
            d.pop(k, None)
        return d

    # ---------------------------------------------------------------- persistence
    def save(self, path: Path = MODEL_PATH) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path: Path = MODEL_PATH) -> "MLLayer":
        return joblib.load(path).prepare()
