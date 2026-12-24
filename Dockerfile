# syntax=docker/dockerfile:1
# The awsign service image. Built only in CI from a release tag
# (.github/workflows/image-release.yml) and deployed by digest
# (docs/HOSTED.md):
#   docker build --build-arg SOURCE_COMMIT=$(git rev-parse HEAD) .
# The builder resolves the committed lock with uv; the runtime receives only
# the virtual environment, with the package installed into it, not linked.
FROM python:3.13.11-bookworm@sha256:b3ad23176613a34fcd715a28da314a0cbbd230dcc68798efb80ec30292b2a683 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

COPY --from=ghcr.io/astral-sh/uv:0.11.21@sha256:ff07b86af50d4d9391d9daf4ff89ce427bc544f9aae87057e69a1cc0aa369946 /uv /bin/

WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13.11-slim-bookworm@sha256:20080e807bfc404f8450b185cf0fc95d553462673598549613735f70a5b4d5d0

# The exact commit the image is built from.
ARG SOURCE_COMMIT
RUN test "${#SOURCE_COMMIT}" -eq 40 \
    && case "$SOURCE_COMMIT" in *[!0-9a-f]*) exit 1;; esac
LABEL org.opencontainers.image.revision=$SOURCE_COMMIT \
      org.opencontainers.image.source=https://github.com/awebai/approval-service

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:$PATH \
    HOME=/home/awsign \
    PORT=8030

COPY --from=builder /app/.venv /app/.venv

# A fixed UID, so a mounted metadata disk and secret files can be owned by
# the service user alone. No USER: deploy/start.sh starts as whoever the
# platform runs, makes the disk usable (as root, only if needed) and becomes
# that user before migrating and serving.
RUN groupadd --gid 10001 awsign \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin awsign \
    && install -d -o awsign -g awsign -m 0700 /var/lib/awsign \
    && command -v setpriv
COPY --chmod=0755 deploy/start.sh /usr/local/bin/awsign-start
WORKDIR /home/awsign

EXPOSE 8030
# /health answers 200 while the database is reachable, even when hardware
# metadata has expired (docs/deployment.md).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ['PORT']+'/health',timeout=4).close()"]
# Each start drops to the awsign user, applies pending migrations as its own
# command, then serves on every interface at the platform's PORT. The serve
# start installs the FIDO metadata pin packaged in this image into the disk
# cache (docs/HOSTED.md section 6). Configuration is the AWSIGN_ environment;
# no address is built in.
CMD ["awsign-start"]
