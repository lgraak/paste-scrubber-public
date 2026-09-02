ARG PYTHON_IMAGE=python:3.12.14-slim-bookworm@sha256:0f5b26b9518d002b6173fd61daad821fa340635ebfec5bba471013f9ca114579
ARG GO_IMAGE=golang:1.24.11-bookworm@sha256:656be510c8b4d33acf4eac8575b7f04a3e30b705c152dc6bde112dbe1a87b602

FROM ${GO_IMAGE} AS gitleaks-builder

WORKDIR /build

COPY tools/gitleaks-helper/go.mod tools/gitleaks-helper/go.sum ./
RUN go mod download \
    && go mod verify

COPY tools/gitleaks-helper/main.go ./
RUN CGO_ENABLED=0 go build \
        -trimpath \
        -buildvcs=false \
        -ldflags="-s -w" \
        -o /out/paste-scrubber-gitleaks-helper . \
    && cp /go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.30.1/LICENSE /out/GITLEAKS-LICENSE

FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY requirements-runtime.lock pyproject.toml README.md ./
COPY src ./src

RUN python -m pip wheel \
        --require-hashes \
        --no-deps \
        --wheel-dir /wheels \
        --requirement requirements-runtime.lock \
    && python -m pip wheel \
        --no-deps \
        --wheel-dir /wheels \
        .

FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp

WORKDIR /app

COPY requirements-runtime.lock /tmp/requirements-runtime.lock
COPY --from=builder /wheels /tmp/wheels
COPY --from=gitleaks-builder --chmod=0555 /out/paste-scrubber-gitleaks-helper /usr/local/libexec/paste-scrubber-gitleaks-helper
COPY --from=gitleaks-builder --chmod=0444 /out/GITLEAKS-LICENSE /usr/share/doc/paste-scrubber/GITLEAKS-LICENSE

RUN chmod 0555 /usr/share/doc/paste-scrubber \
    && python -m pip install \
        --no-cache-dir \
        --no-index \
        --find-links=/tmp/wheels \
        --require-hashes \
        --requirement /tmp/requirements-runtime.lock \
    && python -m pip install \
        --no-cache-dir \
        --no-index \
        --no-deps \
        --find-links=/tmp/wheels \
        paste-scrubber==1.0.3 \
    && python -m pip uninstall --yes pip setuptools wheel \
    && rm -rf /tmp/requirements-runtime.lock /tmp/wheels

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=2).read(1)"]

STOPSIGNAL SIGTERM

CMD ["python", "-m", "paste_scrubber", "--host", "0.0.0.0", "--port", "8000"]
