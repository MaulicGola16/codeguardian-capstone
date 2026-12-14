# github-mcp: build from the repository root
#   docker build -f mcp_servers/github_mcp/Dockerfile -t github-mcp .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MCP_HOST=0.0.0.0 MCP_PORT=8000

WORKDIR /app
COPY mcp_servers/github_mcp/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/server_base.py mcp_servers/
COPY mcp_servers/github_mcp/ mcp_servers/github_mcp/

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "mcp_servers.github_mcp.server"]
