# syntax=docker/dockerfile:1
# Hounder PoC image: Python 3.15 (README target), non-root, pyzbar + libzbar0 for QR decoding.
ARG PYTHON_VERSION=3.15

FROM python:${PYTHON_VERSION}-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip build
COPY pyproject.toml DEVELOPMENT.md hounder.example.toml ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:${PYTHON_VERSION}-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOUNDER_CONFIG=/config/hounder.toml \
    HOUNDER_DATA_DIR=/data
RUN apt-get update \
 && apt-get install -y --no-install-recommends libzbar0 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 hounder \
 && mkdir -p /data /config && chown hounder:hounder /data /config
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir "$(ls /tmp/hounder-*.whl)[qr]" && rm /tmp/*.whl
COPY --chown=hounder:hounder hounder.example.toml /config/hounder.example.toml
USER hounder
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["hounder"]
CMD ["--help"]
