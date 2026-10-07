import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score
from pathlib import Path
from src.utils.logger import get_logger
import json

log = get_logger(__name__)
MODEL = Path("models/model_if.pkl")
FEAT = Path("data/processed/features.csv")
LABEL = Path("data/processed/labels.csv")
METRICS = Path("models/metrics_if.json")

def main():
    """Train Isolation Forest model."""
    df = pd.read_csv(FEAT)
    labels = pd.read_csv(LABEL)
    merged = df.merge(labels, on="id", how="inner")
    if merged.empty:
        log.error("No matching features and labels")
        raise ValueError("No valid training data")
    X = merged.drop(columns=["id", "label"]).values
    y = merged["label"].map({"Attack": 1, "Normal": 0}).values
    clf = IsolationForest(contamination=0.05, random_state=42)
    clf.fit(X)
    preds = (clf.decision_function(X) < 0).astype(int)
    metrics = {
        "precision": float(precision_score(y, preds)),
        "recall": float(recall_score(y, preds)),
        "f1": float(f1_score(y, preds))
    }
    joblib.dump({"clf": clf, "bounds": {"min_score": clf.decision_function(X).min(), "max_score": clf.decision_function(X).max()}}, MODEL)
    with METRICS.open("w") as f:
        json.dump(metrics, f, indent=2)
    log.info(f"IsolationForest model saved to {MODEL}, metrics: {metrics}")

if __name__ == "__main__":
    main()