import pandas as pd
import joblib
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score
from pathlib import Path
from src.utils.logger import get_logger
from src.features.build_features import extract
from src.utils.tokeniser import URLTokenizer
import json

log = get_logger(__name__)
FEEDBACK_PATH = Path("data/feedback/feedback.csv")
MODEL_RF_PATH = Path("models/model_rf.pkl")
MODEL_CNN_PATH = Path("models/model_cnn.tflite")
MODEL_IF_PATH = Path("models/model_if.pkl")
METRICS_RF_PATH = Path("models/metrics_rf.json")
METRICS_CNN_PATH = Path("models/metrics_cnn.json")
METRICS_IF_PATH = Path("models/metrics_if.json")
FEAT_PATH = Path("data/processed/features.csv")
LABEL_PATH = Path("data/processed/labels.csv")
RAW_PATH = Path("data/processed/raw_requests.csv")

def main():
    if not FEEDBACK_PATH.exists():
        log.warning("No feedback data found, skipping retraining")
        return
    feedback = pd.read_csv(FEEDBACK_PATH)
    if feedback.empty:
        log.warning("Feedback data is empty, skipping retraining")
        return
    feat_rows = []
    raw_rows = []
    for _, row in feedback.iterrows():
        block = f"{row['method']} {row['url']} HTTP/1.1\nHost: localhost:8080\nUser-Agent: {row['user_agent']}\n\n{row['body']}"
        feat, raw = extract(block)
        if feat and raw:
            feat["id"] = len(feat_rows) + 1
            raw["id"] = len(feat_rows) + 1
            feat_rows.append(feat)
            raw_rows.append(raw)
    if not feat_rows:
        log.warning("No valid features extracted from feedback")
        return
    new_features = pd.DataFrame(feat_rows)
    new_raw = pd.DataFrame(raw_rows)
    new_labels = pd.DataFrame({
        "id": new_features["id"],
        "label": feedback["label"].map({"malicious": "Attack", "benign": "Normal"})
    })
    orig_features = pd.read_csv(FEAT_PATH) if FEAT_PATH.exists() else pd.DataFrame()
    orig_labels = pd.read_csv(LABEL_PATH) if LABEL_PATH.exists() else pd.DataFrame()
    orig_raw = pd.read_csv(RAW_PATH) if RAW_PATH.exists() else pd.DataFrame()
    features = pd.concat([orig_features, new_features], ignore_index=True)
    labels = pd.concat([orig_labels, new_labels], ignore_index=True)
    raw = pd.concat([orig_raw, new_raw], ignore_index=True)
    features.to_csv(FEAT_PATH, index=False)
    labels.to_csv(LABEL_PATH, index=False)
    raw.to_csv(RAW_PATH, index=False)
    merged = raw.merge(labels, on="id", how="inner")
    if merged.empty:
        log.error("No matching raw requests and labels for retraining")
        return
    texts = (merged["url"] + "\n" + merged["body"].fillna("")).tolist()
    y = merged["label"].map({"Attack": 1, "Normal": 0}).values
    # Retrain Random Forest
    merged_feat = features.merge(labels, on="id", how="inner")
    X_rf = merged_feat.drop(columns=["id", "label"]).values
    clf_rf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1)
    clf_rf.fit(X_rf, y)
    preds_rf = clf_rf.predict(X_rf)
    metrics_rf = {
        "precision": float(precision_score(y, preds_rf)),
        "recall": float(recall_score(y, preds_rf)),
        "f1": float(f1_score(y, preds_rf))
    }
    joblib.dump(clf_rf, MODEL_RF_PATH)
    with METRICS_RF_PATH.open("w") as f:
        json.dump(metrics_rf, f, indent=2)
    log.info(f"Retrained RF model saved to {MODEL_RF_PATH}, metrics: {metrics_rf}")
    # Retrain CNN
    tokenizer = URLTokenizer(max_len=512, vocab_size=128)
    tokenizer.fit(texts)
    X_cnn = tokenizer.texts_to_sequences(texts)
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(512,)),
        tf.keras.layers.Embedding(input_dim=128, output_dim=64, input_length=512),
        tf.keras.layers.Conv1D(64, 3, activation="relu"),
        tf.keras.layers.GlobalMaxPool1D(),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dense(1, activation="sigmoid")
    ])
    model.compile(loss="binary_crossentropy", optimizer="adam", metrics=["accuracy"])
    model.fit(X_cnn, y, epochs=10, batch_size=256, verbose=0)
    preds_cnn = (model.predict(X_cnn) > 0.5).astype("int32")
    metrics_cnn = {
        "precision": float(precision_score(y, preds_cnn)),
        "recall": float(recall_score(y, preds_cnn)),
        "f1": float(f1_score(y, preds_cnn))
    }
    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    tflite_model = converter.convert()
    with open(MODEL_CNN_PATH, "wb") as f:
        f.write(tflite_model)
    with METRICS_CNN_PATH.open("w") as f:
        json.dump(metrics_cnn, f, indent=2)
    log.info(f"Retrained CNN model saved to {MODEL_CNN_PATH}, metrics: {metrics_cnn}")
    # Retrain Isolation Forest
    clf_if = IsolationForest(contamination=0.05, random_state=42)
    clf_if.fit(X_rf)
    preds_if = (clf_if.decision_function(X_rf) < 0).astype(int)
    metrics_if = {
        "precision": float(precision_score(y, preds_if)),
        "recall": float(recall_score(y, preds_if)),
        "f1": float(f1_score(y, preds_if))
    }
    joblib.dump({"clf": clf_if, "bounds": {"min_score": clf_if.decision_function(X_rf).min(), "max_score": clf_if.decision_function(X_rf).max()}}, MODEL_IF_PATH)
    with METRICS_IF_PATH.open("w") as f:
        json.dump(metrics_if, f, indent=2)
    log.info(f"Retrained IsolationForest model saved to {MODEL_IF_PATH}, metrics: {metrics_if}")

if __name__ == "__main__":
    main()