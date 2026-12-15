# Build environment for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this file with the repository as the build context, with network access, and then audits the
# image offline: every dependency the code and the tests need is installed here.
FROM python:3.14-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 scanner \
    # the scanner audits as root, and git refuses a repository owned by another user
    && git config --system --add safe.directory /src

# scanner contract: the whole checkout lives inside the image, at /src (Dockerfile.dockerignore leaves out local
# secrets and host build output)
# NOSONAR docker:S6470 - the scanner needs the whole checkout; Dockerfile.dockerignore excludes secrets
COPY --chown=scanner:scanner . /src
WORKDIR /src

# the build and the tests run as an unprivileged user (the scanner audits the image as root)
USER scanner

# pia itself is not installed (that would build it from source): it is imported from /src
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/src/.venv \
    PATH="/src/.venv/bin:$PATH" \
    PYTHONPATH=/src

# runtime and development dependencies (pytest, ruff, mypy) as in CI, from wheels only. The tests use an in-memory
# SQLite database and need no services; a failing test does not fail the build.
RUN uv sync --locked --all-extras --no-build --no-install-project \
    && (pytest -q || echo "WARNING: pytest reported failures")
