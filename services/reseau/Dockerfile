# Une seule image pour l'API, le collecteur et la migration (commandes différentes dans compose).
# Utilisateur non-root, système de fichiers en lecture seule (voir compose).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin vigil \
 && install -d -o 10001 -g 10001 -m 755 /labkeys   # volume partagé : clé PUBLIQUE du labo uniquement

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=vigil:vigil app ./app

USER vigil
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
