# orchestrator: LangGraph workflow + API (build from the repository root)
#   docker build -f services/orchestrator/Dockerfile -t orchestrator .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CHECKPOINT_PATH=/state/checkpoints.sqlite REPORT_DIR=/state/reports

WORKDIR /app
COPY services/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY common/ common/
COPY rag/ rag/
COPY services/ services/

RUN useradd --create-home --uid 10001 appuser && mkdir -p /state && chown appuser /state
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.orchestrator.api:app", "--host", "0.0.0.0", "--port", "8000"]
