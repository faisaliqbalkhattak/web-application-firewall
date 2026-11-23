import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from waf.engine import Engine           # noqa: E402
from waf.ml import MODEL_PATH, MLLayer  # noqa: E402


@pytest.fixture(scope="session")
def ml() -> MLLayer:
    """The real trained model if present, otherwise a small quick-trained one so the suite runs anywhere."""
    if MODEL_PATH.exists():
        return MLLayer.load()
    import numpy as np
    from waf.dataset import load_csic
    from waf.synth import benign_requests, benign_static, benign_xml
    items = load_csic("train", limit=4000)
    extra = benign_requests(1500) + benign_static(600) + benign_xml(200)
    reqs = [r for r, _ in items] + extra
    y = [l for _, l in items] + [0] * len(extra)
    return MLLayer().fit(reqs, np.asarray(y), log=lambda *_: None).prepare()


@pytest.fixture()
def engine(ml) -> Engine:
    return Engine(ml, mode="block", paranoia=2)
