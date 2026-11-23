"""Dataset access: CSIC-2010 (labelled HTTP traffic) with a fixed, reproducible train/test split."""
from __future__ import annotations

from pathlib import Path

from .request import Request, iter_csic

ROOT = Path(__file__).resolve().parent.parent
CSIC_DIR = ROOT / "data" / "csic2010"


def load_csic(split: str, limit: int | None = None) -> list[tuple[Request, int]]:
    """split='train': normalTrafficTraining + even-id anomalous; split='test': normalTrafficTest + odd-id anomalous.
    Label 0 = valid, 1 = attack. The split is deterministic so training and evaluation never overlap."""
    if split not in ("train", "test"):
        raise ValueError("split must be 'train' or 'test'")
    normal = CSIC_DIR / ("normalTrafficTraining.txt" if split == "train" else "normalTrafficTest.txt")
    attack = CSIC_DIR / "anomalousTrafficTest.txt"
    parity = 0 if split == "train" else 1
    items: list[tuple[Request, int]] = []
    for _id, _label, req in iter_csic(normal):
        items.append((req, 0))
    for rid, _label, req in iter_csic(attack):
        if rid % 2 == parity:
            items.append((req, 1))
    if limit:
        step = max(1, len(items) // limit)
        items = items[::step][:limit]
    return items
