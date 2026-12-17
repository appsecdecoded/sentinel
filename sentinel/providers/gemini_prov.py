import os
from typing import Any
from sentinel.providers.base import BaseLLMProvider, ProviderConfigError


class GeminiProvider(BaseLLMProvider):
    """Provider wrapping the Google GenAI SDK."""

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        temperature: float = 0.0,
        client: Any | None = None,
    ) -> None:
        self.model = model
        self.temperature = temperature

        if client is not None:
            self.client = client
            return

        resolved_key = (
            api_key
            or os.getenv("GEMINI_API_KEY")
            or os.getenv("GOOGLE_API_KEY")
        )
        if not resolved_key:
            raise ProviderConfigError(
                "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set. Export it or pass --api-key."
            )

        from google import genai

        self.client = genai.Client(api_key=resolved_key)

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        from google.genai import types

        response = self.client.models.generate_content(
            model=self.model,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=self.temperature,
            ),
        )
        return response.text or ""