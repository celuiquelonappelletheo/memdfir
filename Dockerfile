FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md THIRD_PARTY.md LICENSE.md ./
COPY LICENSES/ LICENSES/
COPY analyzer/ analyzer/
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels "pip==26.3.1" ".[image]"

FROM python:3.12-slim
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels python -m pip install --no-cache-dir --no-index --find-links=/wheels --upgrade pip \
    && python -m venv "$VIRTUAL_ENV" \
    && "$VIRTUAL_ENV/bin/python" -m pip install --no-cache-dir --no-index --find-links=/wheels --upgrade pip
ENV XDG_CACHE_HOME=/cache PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels python -m pip install --no-cache-dir --no-index --find-links=/wheels "memdfir[image]" && python -m pip check
WORKDIR /work
RUN mkdir -p /cache/volatility3/symbols output logs && chown -R 10001:10001 /work /cache
COPY examples/ examples/
USER 10001:10001
ENTRYPOINT ["memdfir"]
CMD []

