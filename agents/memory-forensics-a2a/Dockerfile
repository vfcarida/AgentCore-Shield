# syntax=docker/dockerfile:1.7
# Build from the repository root, for AWS Graviton (arm64):
#   docker buildx build --platform linux/arm64 -f agents/memory-forensics-a2a/Dockerfile -t shield-memory-forensics-a2a:<version> .
# Base images are pinned by version and digest. Update both together.

FROM --platform=linux/arm64 ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM --platform=linux/arm64 python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY packages/strands-agentcore-shield packages/strands-agentcore-shield
COPY agents agents
RUN uv sync --frozen --no-dev --no-editable --package shield-memory-forensics-a2a --extra observability

FROM --platform=linux/arm64 python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
RUN groupadd --system --gid 10001 shield \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin shield
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AGENT_OBSERVABILITY_ENABLED=true \
    OTEL_PYTHON_DISTRO=aws_distro \
    OTEL_PYTHON_CONFIGURATOR=aws_configurator \
    UNIFIED_TRACES_DESTINATION_ENABLED=true
# Configuration comes from SSM Parameter Store. Set only SHIELD_SSM_PREFIX and AWS_REGION at deploy time.
WORKDIR /app
USER 10001:10001
EXPOSE 9000
ENTRYPOINT ["opentelemetry-instrument", "python", "-m", "memory_forensics_a2a.main"]