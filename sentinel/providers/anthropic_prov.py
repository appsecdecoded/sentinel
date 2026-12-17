import os
from typing import Any
from sentinel.providers.base import BaseLLMProvider, ProviderConfigError


class AnthropicProvider(BaseLLMProvider):
    """Provider wrapping the Anthropic Messages API."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.0,
        client: Any | None = None,
    ) -> None:
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature

        if client is not None:
            self.client = client
            return

        resolved_key = api_key or os.getenv("ANTHROPIC_API_KEY")
        if not resolved_key:
            raise ProviderConfigError(
                "ANTHROPIC_API_KEY is not set. Export it or pass --api-key."
            )

        import anthropic

        self.client = anthropic.Anthropic(api_key=resolved_key)

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
        )
        blocks = getattr(response, "content", []) or []
        parts = [
            block.text
            for block in blocks
            if getattr(block, "type", None) == "text"
            and isinstance(getattr(block, "text", None), str)
        ]
        return "\n".join(parts)