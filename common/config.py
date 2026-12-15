"""Configuration loader (project guide, Appendix B).

Values come from environment variables. Locally a .env file fills them in; in
Azure, Container Apps sets them and secrets arrive as Key Vault references.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Azure OpenAI
    aoai_endpoint: str | None = None
    # Prefer Entra ID (managed identity / az login). The key is a fallback for local runs
    # when the identity has no data-plane role; in Azure it comes from Key Vault.
    aoai_api_key: SecretStr | None = None
    aoai_api_version: str | None = None
    chat_deployment: str = "chat"
    embed_deployment: str = "embed"

    # Azure AI Search
    search_endpoint: str | None = None
    search_api_key: SecretStr | None = None  # fallback when Entra ID lacks data-plane roles
    search_index: str = "security-knowledge"

    # Cosmos DB
    cosmos_endpoint: str | None = None
    cosmos_key: SecretStr | None = None  # fallback when Entra ID lacks the data-plane role
    cosmos_db: str = "codeguardian"

    # Blob Storage
    blob_account_url: str | None = None
    report_container: str = "reports"

    # Key Vault
    keyvault_url: str | None = None

    # Pull request gate (Phase 10)
    public_base_url: str | None = None  # where reports are reachable (links in PR reviews)
    override_reviewers: str = ""  # comma-separated GitHub logins allowed to override a block

    # GitHub (secrets: never logged, never printed)
    webhook_secret: SecretStr | None = None
    github_app_id: str | None = None
    github_private_key: SecretStr | None = None

    # MCP servers
    repo_mcp_url: str | None = None
    analysis_mcp_url: str | None = None
    github_mcp_url: str | None = None

    # A2A agents
    # Set A2A_ENABLED=true to make the Orchestrator call agents over A2A instead of in-process.
    a2a_enabled: bool = False
    a2a_shared_secret: SecretStr | None = None  # signs agent-to-agent tokens (Key Vault)
    a2a_timeout_seconds: int = Field(default=180, ge=5)  # per call; scanning gets 3x
    a2a_retries: int = Field(default=1, ge=0)
    scanner_a2a_url: str | None = None
    validator_a2a_url: str | None = None
    report_a2a_url: str | None = None
    report_validator_a2a_url: str | None = None
    prgate_a2a_url: str | None = None

    # Foundry Agent Service
    foundry_project_endpoint: str | None = None
    foundry_agent_id: str | None = None
    # "local" (Phase 6 agent) or "foundry" (the report-validator agent on Foundry, Phase 11A)
    report_validator_backend: str = "local"
    repo_mcp_public_url: str | None = None  # repo-mcp reachable from Foundry (MCP tool)

    # Safety and cost limits
    max_files: int = Field(default=200, ge=1)
    max_tokens_per_file: int = Field(default=6000, ge=100)
    scan_timeout_seconds: int = Field(default=600, ge=10)
    max_llm_files: int = Field(default=12, ge=1)  # files the scanner sends to the LLM per run
    max_tool_calls: int = Field(default=120, ge=5)  # MCP + RAG tool calls per run
    max_tool_rounds_per_file: int = Field(default=4, ge=1)  # LLM tool-use turns per file
    llm_concurrency: int = Field(default=4, ge=1)
    scanner_prompt_version: str = "v2"  # v1 (Phase 5 baseline) or v2 (with checklist)
    rag_top_k: int = Field(default=4, ge=0, le=10)  # knowledge passages; 0 = no RAG tool
    max_tokens_per_scan: int = Field(default=400_000, ge=1000)  # LLM tokens, all agents
    # files never sent to the model, comma-separated globs (common/denylist.py); unset =
    # defaults (secrets, keys, customer data), empty = off
    llm_deny_patterns: str | None = None

    # Orchestrator (Phase 8)
    scan_groups: int = Field(default=3, ge=1)  # parallel scan branches
    report_max_retries: int = Field(default=1, ge=0)  # report rebuilds before failing
    # PR gate: block on findings in the changed lines only ("changed") or anywhere in the
    # scanned files ("all", the behaviour before Phase 13)
    gate_scope: Literal["changed", "all"] = "changed"
    checkpoint_path: str = ".state/checkpoints.sqlite"
    report_dir: str = ".state/reports"  # local report store until Blob Storage (Phase 12)

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    """Settings are read once per process; call get_settings.cache_clear() in tests."""
    return Settings()
