# Stage 1: build wheel/install dependencies cleanly
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --prefix=/install .

# Stage 2: minimal non-root runtime image
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 1001 appgroup \
    && useradd --uid 1001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser \
    && mkdir -p /work/output \
    && chown -R appuser:appgroup /work

COPY --from=builder /install /usr/local

WORKDIR /work
USER 1001:1001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import incident_radar; print(incident_radar.__version__)"]

ENTRYPOINT ["incident-radar"]
CMD ["run", "--output-dir", "/work/output"]
