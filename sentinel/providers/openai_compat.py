import os
from typing import Any
from sentinel.providers.base import BaseLLMProvider, ProviderConfigError

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"


class OpenAICompatibleProvider(BaseLLMProvider):
    """Provider supporting OpenAI and OpenAI-compatible local servers (e.g. Ollama)."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120.0,
        client: Any | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url
        self.temperature = temperature

        if client is not None:
            self.client = client
            return

        if base_url is not None:
            resolved_key = api_key or os.getenv("OPENAI_API_KEY") or "ollama"
        else:
            resolved_key = api_key or os.getenv("OPENAI_API_KEY")
            if not resolved_key:
                raise ProviderConfigError(
                    "OPENAI_API_KEY is not set. Export it or pass --api-key."
                )

        from openai import OpenAI

        kwargs: dict[str, Any] = {
            "api_key": resolved_key,
            "timeout": timeout,
        }
        if base_url is not None:
            kwargs["base_url"] = base_url
        self.client = OpenAI(**kwargs)

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=self.temperature,
        )
        return response.choices[0].message.content or ""