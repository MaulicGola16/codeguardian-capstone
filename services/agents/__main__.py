"""Run one agent as an A2A service.

    python -m services.agents scanner-agent [--port 8201]

Environment: A2A_SHARED_SECRET (required), A2A_PUBLIC_URL (URL in the agent card),
REPO_MCP_URL / ANALYSIS_MCP_URL for agents that use MCP tools, and the Azure settings
the agent needs (each container gets only its own).
"""

from __future__ import annotations

import argparse
import os
import sys

from common.config import get_settings
from common.logging import configure_logging
from services.agents.cards import AGENTS
from services.agents.runtime import runtime_for
from services.agents.server import create_agent_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a CodeGuardian agent as an A2A service")
    parser.add_argument("agent", choices=sorted(AGENTS))
    parser.add_argument("--host", default=os.environ.get("A2A_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)
    configure_logging()
    from common import telemetry

    telemetry.setup_telemetry(args.agent)

    import uvicorn

    s = get_settings()
    port = args.port or int(os.environ.get("A2A_PORT", AGENTS[args.agent].port))
    url = os.environ.get("A2A_PUBLIC_URL", f"http://localhost:{port}/")
    secret = s.a2a_shared_secret.get_secret_value() if s.a2a_shared_secret else None
    app = create_agent_app(args.agent, runtime_for(args.agent, s), public_url=url, secret=secret)
    uvicorn.run(telemetry.instrument_asgi(app), host=args.host, port=port, log_config=None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
