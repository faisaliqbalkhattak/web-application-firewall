"""The fast single-request inference path must be numerically identical to scikit-learn."""
import numpy as np

from waf.dataset import load_csic
from waf.ml import featurize_many


def test_fast_inference_matches_sklearn(ml):
    reqs = [r for r, _ in load_csic("test", limit=200)]
    texts, X = featurize_many(reqs)
    ref = ml.predict_arrays(texts, X)
    for i in range(len(reqs)):
        one = ml.predict_one(texts[i], X[i])
        for k in ("p_lr", "p_gb", "anomaly", "p_ml"):
            assert abs(one[k] - ref[k][i]) < 1e-9, (k, i, one[k], ref[k][i])


def test_probabilities_are_valid(ml):
    reqs = [r for r, _ in load_csic("test", limit=100)]
    texts, X = featurize_many(reqs)
    out = ml.predict_arrays(texts, X)
    for v in out.values():
        assert np.all(v >= 0) and np.all(v <= 1)


def test_model_separates_classes_on_csic_holdout(ml):
    items = load_csic("test", limit=1500)
    reqs = [r for r, _ in items]
    y = np.array([l for _, l in items])
    texts, X = featurize_many(reqs)
    p = ml.predict_arrays(texts, X)["p_ml"]
    assert p[y == 1].mean() > p[y == 0].mean() + 0.4
    # rank-based AUC
    order = np.argsort(p)
    ranks = np.empty(len(p)); ranks[order] = np.arange(len(p))
    auc = (ranks[y == 1].sum() - (y == 1).sum() * ((y == 1).sum() - 1) / 2) / ((y == 1).sum() * (y == 0).sum())
    assert auc > 0.9


def test_model_save_load_roundtrip(ml, tmp_path):
    from waf.ml import MLLayer
    ml.save(tmp_path / "m.joblib")
    again = MLLayer.load(tmp_path / "m.joblib")
    reqs = [r for r, _ in load_csic("test", limit=20)]
    texts, X = featurize_many(reqs)
    a, b = ml.predict_arrays(texts, X)["p_ml"], again.predict_arrays(texts, X)["p_ml"]
    assert np.allclose(a, b)
