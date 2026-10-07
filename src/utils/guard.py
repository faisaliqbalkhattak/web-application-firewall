import os, joblib, tensorflow as tf
from pathlib import Path

MODELS_DIR = Path("models")

def load_models():
    return {
        "rf": joblib.load(MODELS_DIR / "model_rf.pkl"),
        "cnn": tf.keras.models.load_model(MODELS_DIR / "model_cnn.keras"),
        "if": joblib.load(MODELS_DIR / "model_if.pkl"),
    }

def predict_all(models, url):
    from src.utils.tokeniser import URLTokeniser
    X = URLTokeniser().transform([url])[0:1]
    rf, cnn, iso = models["rf"], models["cnn"], models["if"]

    p1 = rf.predict_proba(X)[0, 1]
    p2 = cnn.predict(X[..., None])[0, 0]
    p3 = (iso.decision_function(X)[0] < 0).astype(float)

    score = (p1 + p2 + p3) / 3
    label = "malicious" if score > 0.5 else "benign"
    return label, float(score)