FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TMA_DB=/data/runs.sqlite
WORKDIR /app
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt -c constraints.txt \
    && mkdir /data && chown 10001:10001 /data
COPY missing_alert ./missing_alert
COPY rules ./rules
USER 10001:10001
EXPOSE 8765
HEALTHCHECK --interval=20s --timeout=4s --start-period=8s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3).close()"
CMD ["python","-m","uvicorn","missing_alert.api:create_app","--factory","--host","0.0.0.0","--port","8765","--no-proxy-headers"]
