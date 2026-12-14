"""LangChain chat model for the Azure OpenAI chat deployment.

Uses the Azure OpenAI v1 endpoint, so no api-version is needed. Authentication is Entra
ID (managed identity or az login) unless AOAI_API_KEY is set (local .env, or a Key Vault
reference in Azure). No key is ever written in code.
"""

from __future__ import annotations

from common.config import Settings, get_settings
from rag.azure_clients import COGNITIVE_SCOPE, ConfigError, _credential, openai_base_url


def chat_model(settings: Settings | None = None, *, temperature: float = 0.0):
    from langchain_openai import ChatOpenAI

    s = settings or get_settings()
    if not s.aoai_endpoint:
        raise ConfigError("AOAI_ENDPOINT is not set")
    if s.aoai_api_key is not None and s.aoai_api_key.get_secret_value():
        api_key = s.aoai_api_key
    else:
        from azure.identity import get_bearer_token_provider

        api_key = get_bearer_token_provider(_credential(), COGNITIVE_SCOPE)
    return ChatOpenAI(
        model=s.chat_deployment,
        base_url=openai_base_url(s.aoai_endpoint),
        api_key=api_key,
        temperature=temperature,
        timeout=120,
        max_retries=3,
    )
