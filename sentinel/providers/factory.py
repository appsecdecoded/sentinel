import os
from sentinel.providers.anthropic_prov import AnthropicProvider
from sentinel.providers.base import BaseLLMProvider, ProviderConfigError
from sentinel.providers.gemini_prov import GeminiProvider
from sentinel.providers.openai_compat import (
    DEFAULT_OLLAMA_BASE_URL,
    OpenAICompatibleProvider,
)

DEFAULT_MODELS = {
    "ollama": "nemotron-3.5-bolt:e4b",
    "openai": "gpt-4o",
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
}


def create_provider(
    provider: str,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    temperature: float = 0.0,
) -> BaseLLMProvider:
    """Instantiate the requested LLM provider by name."""
    name = provider.strip().lower()
    if name not in DEFAULT_MODELS:
        supported = ", ".join(sorted(DEFAULT_MODELS))
        raise ProviderConfigError(
            f"Unsupported provider '{provider}'. Choose one of: {supported}."
        )

    resolved_model = model or DEFAULT_MODELS[name]

    if name == "ollama":
        resolved_base_url = (
            base_url
            or os.getenv("OLLAMA_BASE_URL")
            or DEFAULT_OLLAMA_BASE_URL
        )
        return OpenAICompatibleProvider(
            model=resolved_model,
            api_key=api_key or "ollama",
            base_url=resolved_base_url,
            temperature=temperature,
        )

    if name == "openai":
        return OpenAICompatibleProvider(
            model=resolved_model,
            api_key=api_key,
            base_url=base_url,
            temperature=temperature,
        )

    if name == "anthropic":
        return AnthropicProvider(
            model=resolved_model,
            api_key=api_key,
            temperature=temperature,
        )

    return GeminiProvider(
        model=resolved_model,
        api_key=api_key,
        temperature=temperature,
    )