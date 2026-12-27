# uv: the official image, pinned by digest, copied into the build stage only.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b AS build
COPY --from=uv /uv /opt/uv/uv
COPY requirements.opcua.lock /tmp/requirements.opcua.lock
RUN /opt/uv/uv venv --python /usr/local/bin/python3 /venv \
 && /opt/uv/uv pip install --no-cache --require-hashes --compile-bytecode \
      --python /venv/bin/python -r /tmp/requirements.opcua.lock

FROM ghcr.io/xore-inc/base-python:3.15-slim@sha256:107d2f8c1697ee3deb118cfffa6a5a1afb64ee93774d5c6aac1922939583c02b
# Package fixes newer than the pinned base, and no system pip: nothing here calls it.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/python3.15/site-packages/pip \
           /usr/local/lib/python3.15/site-packages/pip-*.dist-info
COPY --from=build /venv /venv
COPY main.py front.py processor.py eventlog.py /app/
RUN /venv/bin/python -m compileall -q /app
EXPOSE 4840
USER 65534:65534
ENTRYPOINT ["/venv/bin/python", "-B", "/app/main.py"]
