FROM python:3.15-alpine3.25 AS build
WORKDIR /src
COPY pyproject.toml README.md THIRD_PARTY.md LICENSE.md ./
COPY LICENSES/ LICENSES/
COPY analyzer/ analyzer/
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels ".[image]" \
    && python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv install --no-cache-dir --no-index --find-links=/wheels "memdfir[image]" \
    && python -m pip --python /opt/venv check

FROM python:3.15-alpine3.25
RUN apk upgrade --no-cache && python -m pip uninstall --root-user-action=ignore -y pip
COPY --from=build /opt/venv /opt/venv
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
ENV XDG_CACHE_HOME=/cache PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /work
RUN mkdir -p /cache/volatility3/symbols output logs && chown -R 10001:10001 /work /cache
COPY examples/ examples/
USER 10001:10001
ENTRYPOINT ["memdfir"]
CMD []

