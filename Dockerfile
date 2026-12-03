# ULPF - Universal Log Pre-processing Framework
# Build:  docker build -t ulpf .
# Run:    docker run --rm ulpf            (shows the available commands)
FROM python:3.12-slim

# uv installs exactly the versions pinned in uv.lock
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1
RUN pip install --no-cache-dir uv

WORKDIR /app

# Dependencies first: this step is rebuilt only when pyproject.toml or uv.lock change
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev

# The code and its config files (sources.yaml, mappings, MITRE rules)
COPY ulpf ./ulpf

RUN groupadd --system --gid 10001 ulpf \
    && useradd --system --uid 10001 --gid ulpf --home-dir /app --no-create-home ulpf \
    && mkdir -p /app/data \
    && chown ulpf:ulpf /app/data

ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# Logs in, events/quarantine out. Always mount a host folder here (see docker-compose.yml)
VOLUME ["/app/data"]
USER 10001:10001

ENTRYPOINT ["python", "-m", "ulpf"]
CMD ["--help"]
