import json
import csv
from pathlib import Path
from typing import Literal
import joblib
import pandas as pd
import numpy as np
import tensorflow.lite as tflite
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from src.features.build_features import extract, FIRST_LINE_RE
from src.utils.logger import get_logger
from src.utils.tokeniser import URLTokenizer
import urllib.parse
import asyncio

log = get_logger(__name__)
MODEL_RF_PATH = Path("models/model_rf.pkl")
MODEL_CNN_PATH = Path("models/model_cnn.tflite")
MODEL_IF_PATH = Path("models/model_if.pkl")
METRICS_RF_PATH = Path("models/metrics_rf.json")
METRICS_CNN_PATH = Path("models/metrics_cnn.json")
METRICS_IF_PATH = Path("models/metrics_if.json")
FEEDBACK_PATH = Path("data/feedback/feedback.csv")
TOKENIZER_PATH = Path("models/tokenizer.pkl")

# Load models
try:
    rf = joblib.load(MODEL_RF_PATH)
    interpreter = tflite.Interpreter(model_path=str(MODEL_CNN_PATH))
    interpreter.allocate_tensors()
    if_model = joblib.load(MODEL_IF_PATH)
    if_clf = if_model["clf"]
    if_bounds = if_model.get("bounds", {"min_score": -0.5, "max_score": 0.5})
    tokenizer = URLTokenizer(max_len=512, vocab_size=128)
    tokenizer.load()
except FileNotFoundError as e:
    log.error(f"Model or tokenizer file missing: {e}")
    raise HTTPException(status_code=500, detail="Model or tokenizer files missing")

app = FastAPI(title="AI-WAF", version="1.0.0")

class RequestIn(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    method: str = Field(..., pattern="^(GET|POST|DELETE|PUT|HEAD)$")
    user_agent: str = ""
    body: str = Field(default="", max_length=4096)

class ResponseOut(BaseModel):
    action: Literal["allow", "block"]
    score: float
    model: Literal["ensemble"]

@app.get("/healthz")
async def healthz():
    return {"status": "ok"}

def predict_cnn(text):
    try:
        seq = tokenizer.texts_to_sequences([text])
        interpreter.set_tensor(interpreter.get_input_details()[0]['index'], seq.astype(np.float32))
        interpreter.invoke()
        return float(interpreter.get_tensor(interpreter.get_output_details()[0]['index'])[0][0])
    except Exception as e:
        log.error(f"CNN prediction failed: {e}")
        return 0.5  # Fallback score

@app.post("/predict", response_model=ResponseOut)
async def predict(req: RequestIn):
    try:
        log.info(f"Received request: {req.method} {req.url} with body: {req.body[:100] if req.body else 'none'}...")
        decoded_url = urllib.parse.unquote(req.url)
        decoded_body = urllib.parse.unquote(req.body) if req.body else "null"
        block = f"{req.method} {decoded_url} HTTP/1.1\nHost: localhost:8080\nUser-Agent: {req.user_agent}\n\n{decoded_body}"
        feat_dict, _ = extract(block)
        if feat_dict is None:
            raise HTTPException(status_code=422, detail="Cannot parse request")
        x_rf = pd.DataFrame([feat_dict]).drop(columns=["id"])
        p_rf = rf.predict_proba(x_rf)[0, 1]
        text = f"{decoded_url}\n{decoded_body}"
        p_cnn = predict_cnn(text)
        x_if = x_rf.values
        p_if = if_clf.decision_function(x_if)[0]
        p_if_normalized = np.clip((p_if - if_bounds["min_score"]) / (if_bounds["max_score"] - if_bounds["min_score"]), 0, 1)
        try:
            with METRICS_RF_PATH.open() as f:
                metrics_rf = json.load(f)
            with METRICS_CNN_PATH.open() as f:
                metrics_cnn = json.load(f)
            with METRICS_IF_PATH.open() as f:
                metrics_if = json.load(f)
        except FileNotFoundError:
            metrics_rf = metrics_cnn = metrics_if = {"f1": 1.0}
        weights = {"rf": metrics_rf.get("f1", 1.0), "cnn": metrics_cnn.get("f1", 1.0), "if": metrics_if.get("f1", 1.0)}
        total_weight = sum(weights.values())
        p = sum(p * w for p, w in zip([p_rf, p_cnn, p_if_normalized], weights.values())) / total_weight
        action = "block" if p >= 0.5 else "allow"
        async with asyncio.Lock():
            FEEDBACK_PATH.parent.mkdir(exist_ok=True)
            with FEEDBACK_PATH.open("a", newline="") as f:
                writer = csv.writer(f)
                if FEEDBACK_PATH.stat().st_size == 0:
                    writer.writerow(["url", "method", "user_agent", "body", "label", "score"])
                writer.writerow([req.url, req.method, req.user_agent, req.body, "malicious" if action == "block" else "benign", p])
        log.info(f"Prediction: {action} with score {p}")
        return ResponseOut(action=action, score=p, model="ensemble")
    except Exception as e:
        log.error(f"Error processing request: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")