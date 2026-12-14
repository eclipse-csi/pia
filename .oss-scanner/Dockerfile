# Build environment for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this file with the repository as the build context, with network access, and then audits the
# image offline: every dependency the code and the tests need is installed here.
FROM python:3.14-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

ENV UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/src/.venv \
    PATH="/src/.venv/bin:$PATH"

# runtime and development dependencies (pytest, ruff, mypy), as in CI
RUN uv sync --locked --all-extras

# the tests use an in-memory SQLite database and need no services; a failing test does not fail the build
RUN pytest -q || echo "WARNING: pytest reported failures"
