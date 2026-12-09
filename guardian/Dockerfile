# ============================================================================
# Matrix Child Guardian - Dockerfile
# Enthält libolm-dev für matrix-nio[e2e] (Megolm Ende-zu-Ende-Verschlüsselung)
# ============================================================================
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GUARDIAN_CONFIG=/data/config.yaml \
    GUARDIAN_DATA_DIR=/data

# System-Pakete für python-olm (matrix-nio[e2e]) kompilieren & installieren
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    libolm-dev \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
COPY scripts /app/scripts

# Unprivilegierter User + Datenverzeichnis für Crypto-Store & SQLite
RUN useradd -m -u 1000 guardian && \
    mkdir -p /data && \
    chown -R guardian:guardian /app /data

VOLUME ["/data"]
USER guardian

ENTRYPOINT ["python", "-m", "src.main"]
CMD ["--config", "/data/config.yaml"]
