"""Train the ML layer:  python -m waf train"""
from __future__ import annotations

import json
import time

import numpy as np

from .dataset import load_csic
from .ml import MODEL_PATH, MLLayer
from .synth import benign_requests, benign_static, benign_xml


def train(n_synth: int = 12000, limit: int | None = None, log=print) -> MLLayer:
    t0 = time.time()
    log("[train] loading CSIC-2010 training split ...")
    items = load_csic("train", limit=limit)
    reqs = [r for r, _ in items]
    y = [l for _, l in items]
    main, static, xml = benign_requests(n_synth, seed=7), benign_static(4000), benign_xml(1200)
    synth = main + static + xml
    # CSIC labels some parameterless page views (e.g. GET /) as attacks - a dataset artefact. Up-weight the synthetic
    # parameterless pages so ordinary page/asset requests are not learnt as malicious.
    weights = np.asarray([1.0] * len(reqs) + [1.0] * len(main) + [4.0] * len(static) + [2.0] * len(xml))
    reqs += synth
    y += [0] * len(synth)
    log(f"[train] {len(reqs):,} samples ({sum(y):,} attacks, {len(y) - sum(y):,} benign incl. {len(synth):,} synthetic)")
    ml = MLLayer().fit(reqs, np.asarray(y), log=log, weights=weights)
    ml.save()
    log(f"[train] saved {MODEL_PATH}  ({time.time() - t0:.0f}s total)")
    (MODEL_PATH.parent / "model_meta.json").write_text(json.dumps(ml.meta, indent=2))
    return ml


if __name__ == "__main__":
    train()
