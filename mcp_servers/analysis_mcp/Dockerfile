# analysis-mcp: build from the repository root
#   docker build -f mcp_servers/analysis_mcp/Dockerfile -t analysis-mcp .
# Contains semgrep, bandit, pip-audit, ruff and gitleaks. It only reads
# repositories (mounted read-only); it never installs or runs scanned code.
FROM zricethezav/gitleaks:v8.21.2 AS gitleaks

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    MCP_HOST=0.0.0.0 MCP_PORT=8000 CG_WORK_ROOT=/work \
    SEMGREP_SEND_METRICS=off

COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks

WORKDIR /app
COPY mcp_servers/analysis_mcp/requirements.txt mcp_servers/analysis_mcp/requirements-semgrep.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir -r requirements-semgrep.txt \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep

COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/server_base.py mcp_servers/
COPY mcp_servers/repo_mcp/ mcp_servers/repo_mcp/
COPY mcp_servers/analysis_mcp/ mcp_servers/analysis_mcp/

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "mcp_servers.analysis_mcp.server"]
