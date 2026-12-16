# Poetic build of mcp-gsc: upstream server + Google sign-in wrapper.
# Build from the repo root:  docker build -f poetic/Dockerfile .
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GSC_SKIP_OAUTH=true

WORKDIR /app

# Upstream dependencies, installed exactly as locked in upstream's uv.lock so
# an auto-deploy never picks up a newer mcp SDK by surprise. If upstream
# changes pyproject.toml without updating uv.lock, this step fails; that
# shows up in the upstream-sync PR (see poetic/README.md).
COPY pyproject.toml README.md uv.lock ./
RUN uv sync --no-cache --locked --no-install-project

# Wrapper-only dependencies (pinned).
COPY poetic/requirements.txt poetic/requirements.txt
RUN uv pip install --no-cache --python /app/.venv/bin/python -r poetic/requirements.txt

COPY gsc_server.py ./
COPY poetic/ ./poetic/
RUN rm -rf poetic/tests

# Code and venv stay root-owned (read-only for the app). The app user only
# needs its home directory, where upstream keeps its config dir (writes.log).
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 10000
CMD ["/app/.venv/bin/python", "-m", "poetic.app"]
