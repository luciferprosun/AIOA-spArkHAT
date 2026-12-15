FROM python:3.12.16-slim-bookworm@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTHONUNBUFFERED=1 DEMO_LIVE_ENABLED=false
WORKDIR /opt/aioa-live-demo
RUN install -d -m 0755 /opt/aioa-live-demo
COPY --chown=10001:10001 --chmod=0444 deploy/render-live-demo/app.py deploy/render-live-demo/index.html /opt/aioa-live-demo/
EXPOSE 10000
USER 10001:10001
RUN python -c "import ast,pathlib; ast.parse(pathlib.Path('/opt/aioa-live-demo/app.py').read_text()); pathlib.Path('/opt/aioa-live-demo/index.html').read_bytes()"
STOPSIGNAL SIGTERM
CMD ["python", "/opt/aioa-live-demo/app.py"]
