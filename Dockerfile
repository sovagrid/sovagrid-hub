FROM python:3.13-slim

LABEL org.sovagrid.runtime-admission="flock-v1"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
RUN mkdir -p /run/secrets
COPY requirements.txt /app/
RUN python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt
COPY --chown=10001:10001 sovagrid_hub /app/sovagrid_hub
COPY LICENSE ATTRIBUTION.md NOTICE /app/

# The verified server source bundle supplies this public digest at build time.
# Empty means the running image cannot prove a compatible bundle.
ARG SOVAGRID_BUNDLE_MANIFEST_SHA256=""
ENV SOVAGRID_BUNDLE_MANIFEST_SHA256=${SOVAGRID_BUNDLE_MANIFEST_SHA256}
ARG SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256=""
ENV SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256=${SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256}

USER 10001:10001
ENTRYPOINT ["python3", "-m", "sovagrid_hub"]
CMD ["--db", "/data/hub.sqlite", "serve", "--bind", "0.0.0.0", "--port", "8765"]
