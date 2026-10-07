FROM tensorflow/tensorflow:2.16.1-gpu-jupyter AS base
WORKDIR /app

# system deps
RUN apt-get update && \
    apt-get install -y --no-install-recommends tshark cron && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# copy source
COPY . .

# initial offline training
RUN python -m src.data.process_pcap  && \
    python -m src.data.make_labels   && \
    python -m src.features.build_features && \
    python -m src.models.train_rf    && \
    python -m src.models.train_cnn   && \
    python -m src.models.train_isolation_forest

# start cron for nightly retrain & signature update
RUN echo "*/30 * * * * root /usr/local/bin/python -m src.models.retrain  >>/var/log/cron.log 2>&1" \
    >> /etc/cron.d/retrain && \
    echo "0 3 * * * root /usr/local/bin/python -m src.signatures.auto_update >>/var/log/cron.log 2>&1" \
    >> /etc/cron.d/retrain && \
    chmod 0644 /etc/cron.d/retrain && \
    crontab /etc/cron.d/retrain

# expose port
EXPOSE 8000
CMD ["sh", "-c", "cron && uvicorn src.api.serve:app --host 0.0.0.0 --port 8000"]