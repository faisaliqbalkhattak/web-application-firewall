import numpy as np
import pickle
import pandas as pd
import tensorflow as tf
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split
from pathlib import Path
from src.utils.logger import get_logger
from src.utils.tokeniser import URLTokenizer
import json

log = get_logger(__name__)
MODEL = Path("models/model_cnn.tflite")
RAW = Path("data/processed/raw_requests.csv")
LABEL = Path("data/processed/labels.csv")
METRICS = Path("models/metrics_cnn.json")
TOKENIZER = Path("models/tokenizer.pkl")

def main():
    """Train CNN model on tokenized URLs and convert to TFLite."""
    raw = pd.read_csv(RAW)
    labels = pd.read_csv(LABEL)
    merged = raw.merge(labels, on="id", how="inner")
    if merged.empty:
        log.error("No matching raw requests and labels")
        raise ValueError("No valid training data")
    texts = (merged["url"] + "\n" + merged["body"].fillna("")).tolist()
    y = merged["label"].map({"Attack": 1, "Normal": 0}).values
    tokenizer = URLTokenizer(max_len=512, vocab_size=128)
    tokenizer.fit(texts)
    X = tokenizer.texts_to_sequences(texts)
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(512,)),
        tf.keras.layers.Embedding(input_dim=128, output_dim=64, input_length=512),
        tf.keras.layers.Conv1D(64, 3, activation="relu"),
        tf.keras.layers.GlobalMaxPool1D(),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dense(1, activation="sigmoid")
    ])
    model.compile(loss="binary_crossentropy", optimizer="adam", metrics=["accuracy"])
    model.fit(X, y, epochs=10, batch_size=256, verbose=0)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    model.fit(X_train, y_train, epochs=..., batch_size=...)
    preds = (model.predict(X_test) > 0.5).astype("int32")
    metrics = {
        "precision": float(precision_score(y, preds)),
        "recall": float(recall_score(y, preds)),
        "f1": float(f1_score(y, preds))
    }
    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    tflite_model = converter.convert()
    with open(MODEL, "wb") as f:
        f.write(tflite_model)
    with METRICS.open("w") as f:
        json.dump(metrics, f, indent=2)
    log.info(f"CNN model saved to {MODEL}, metrics: {metrics}")
    with open("models/tokenizer.pkl", "wb") as f:
         pickle.dump(tokenizer, f)


if __name__ == "__main__":
    main()