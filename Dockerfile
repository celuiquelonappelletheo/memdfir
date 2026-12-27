FROM alpine:3.25 AS build
RUN apk add --no-cache python3 py3-pip
WORKDIR /src
COPY pyproject.toml README.md THIRD_PARTY.md LICENSE.md ./
COPY LICENSES/ LICENSES/
COPY analyzer/ analyzer/
RUN python3 -m venv --without-pip /opt/venv \
    && python3 -m pip --python /opt/venv install --no-cache-dir ".[image]" \
    && python3 -m pip --python /opt/venv check

FROM alpine:3.25
RUN apk add --no-cache python3 ca-certificates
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
