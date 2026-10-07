import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split
from pathlib import Path
from src.utils.logger import get_logger
import json

log = get_logger(__name__)
MODEL = Path("models/model_rf.pkl")
FEAT = Path("data/processed/features.csv")
LABEL = Path("data/processed/labels.csv")
METRICS = Path("models/metrics_rf.json")

def main():
    """Train Random Forest model."""
    df = pd.read_csv(FEAT)
    labels = pd.read_csv(LABEL)
    merged = df.merge(labels, on="id", how="inner")
    if merged.empty:
        log.error("No matching features and labels")
        raise ValueError("No valid training data")
    X = merged.drop(columns=["id", "label"]).values
    y = merged["label"].map({"Attack": 1, "Normal": 0}).values
    clf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)

    metrics = {
        "precision": float(precision_score(y, preds)),
        "recall": float(recall_score(y, preds)),
        "f1": float(f1_score(y, preds))
    }
    joblib.dump(clf, MODEL)
    with METRICS.open("w") as f:
        json.dump(metrics, f, indent=2)
    log.info(f"RF model saved to {MODEL}, metrics: {metrics}")

if __name__ == "__main__":
    main()