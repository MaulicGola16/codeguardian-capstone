# report-validator-agent: A2A service (build from the repository root)
#   docker build -f services/report_validator_agent/Dockerfile -t report-validator-agent .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    A2A_HOST=0.0.0.0 A2A_PORT=8000 TIKTOKEN_CACHE_DIR=/opt/tiktoken

WORKDIR /app
COPY services/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && python -c "import tiktoken; tiktoken.get_encoding('cl100k_base')"

COPY common/ common/
COPY rag/ rag/
COPY services/ services/

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "services.agents", "report-validator-agent"]
