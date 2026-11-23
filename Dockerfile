# ---- stage 1: train the ML models from the CSIC-2010 dataset -------------------------------
FROM python:3.12-slim AS trainer
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY waf ./waf
COPY data/csic2010 ./data/csic2010
RUN python -m waf train

# ---- stage 2: slim runtime image (no dataset) ----------------------------------------------
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY waf ./waf
COPY demo_app ./demo_app
COPY --from=trainer /app/models ./models
RUN useradd -m waf && mkdir -p data && chown -R waf /app
USER waf
ENV WAF_UPSTREAM=http://shop:9000 PYTHONUNBUFFERED=1
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/__waf/api/health')"
CMD ["python", "-m", "waf", "serve", "--host", "0.0.0.0", "--port", "8000"]
