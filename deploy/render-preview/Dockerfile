FROM python:3.12.16-slim-bookworm@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d AS wheels
WORKDIR /src
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY deploy/nosana/build-requirements.lock tests/requirements-crypto-linux.txt /locks/
RUN python -m pip install --require-hashes -r /locks/build-requirements.lock \
    && python -m pip download --require-hashes -r /locks/requirements-crypto-linux.txt -d /wheels
COPY pyproject.toml README.md LICENSE ./
COPY runtime ./runtime
COPY web ./web
COPY lab ./lab
COPY tui ./tui
RUN python -m pip wheel --no-deps --no-build-isolation --wheel-dir /wheels .

FROM python:3.12.16-slim-bookworm@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 AOIA_HOME=/opt/aioa/state
WORKDIR /opt/aioa
COPY --from=wheels /wheels /wheels
COPY tests/requirements-crypto-linux.txt /opt/aioa/requirements.lock
RUN python -m pip install --no-index --find-links /wheels --require-hashes -r requirements.lock \
    && python -m pip install --no-index --no-deps /wheels/aioa_sparkhat-*.whl \
    && python -m pip check \
    && rm -rf /wheels \
    && install -d -m 0700 -o 10001 -g 10001 /opt/aioa/state
COPY --chown=10001:10001 --chmod=0444 deploy/nosana/qualification-profile.json /opt/aioa/qualification-profile.json
COPY --chmod=0444 deploy/nosana/ingress.py deploy/nosana/smoke-probe.py /opt/aioa/

# Render overlay: expose only the existing shareable offline preview.
# The historical bounded-profile identity is intentionally unchanged.
LABEL org.opencontainers.image.revision="cfb52a91530f3c0c84f0404031121c887f207f11" \
      eu.sparkhat.source.tree="edfd4fdccb71f08d2fa473a1c7e3dd32b26d674a" \
      eu.sparkhat.deployment.mode="bounded-offline-render-preview"
# Explicit traversable preview directory: a COPY-created directory must not
# leave the non-root runtime user unable to open launcher.py (Permission denied).
RUN install -d -m 0755 /opt/aioa/preview && chmod 0755 /opt/aioa
COPY --chown=10001:10001 --chmod=0444 deploy/shareable-preview/server.py deploy/shareable-preview/index.html deploy/shareable-preview/app.js deploy/shareable-preview/style.css /opt/aioa/preview/
COPY --chown=10001:10001 --chmod=0444 deploy/render-preview/launcher.py /opt/aioa/preview/launcher.py
EXPOSE 10000
USER 10001:10001
# Build-time proof the runtime user can read the entrypoint and its assets.
RUN python -c "import ast,pathlib; [ast.parse(pathlib.Path(f'/opt/aioa/preview/{n}').read_text()) for n in ('launcher.py','server.py')]; [pathlib.Path(f'/opt/aioa/preview/{n}').read_bytes() for n in ('index.html','app.js','style.css')]"
STOPSIGNAL SIGTERM
CMD ["python", "/opt/aioa/preview/launcher.py"]
