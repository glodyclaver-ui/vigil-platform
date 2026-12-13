# Image d'exécution minimale, utilisateur non-root, système de fichiers en lecture seule (voir compose)
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin vigil

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=vigil:vigil app ./app

USER vigil
EXPOSE 8000
# --proxy-headers : on fait confiance à l'en-tête X-Forwarded-For posé par Caddy uniquement
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
