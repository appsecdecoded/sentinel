from abc import ABC, abstractmethod
import json
import re
from typing import TypeVar
from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)


class ProviderConfigError(RuntimeError):
    """Raised when an LLM provider is misconfigured or missing credentials."""


def extract_json_object(raw_text: str) -> str:
    """Extract the first valid JSON object string from raw LLM output."""
    cleaned = re.sub(
        r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE
    )
    cleaned = re.sub(
        r"<think>.*$", "", cleaned, flags=re.DOTALL | re.IGNORECASE
    ).strip()

    fenced_blocks = re.findall(
        r"```(?:json)?\s*(.*?)\s*```",
        cleaned,
        flags=re.DOTALL | re.IGNORECASE,
    )
    for block in fenced_blocks:
        candidate = block.strip()
        if candidate.startswith("{"):
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return candidate

    decoder = json.JSONDecoder()
    for idx, ch in enumerate(cleaned):
        if ch == "{":
            try:
                obj, end = decoder.raw_decode(cleaned[idx:])
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return cleaned[idx : idx + end]

    raise ValueError("No valid JSON object found in LLM response.")


class BaseLLMProvider(ABC):
    """Abstract interface for structured LLM completion providers."""

    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        """Send system and user prompts and return raw assistant text."""

    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
        max_retries: int = 1,
    ) -> T:
        """Request structured JSON matching a Pydantic schema with retry on failure."""
        schema_json = json.dumps(schema.model_json_schema(), indent=2)
        base_prompt = (
            f"{user_prompt}\n\n"
            "Respond with ONLY a single valid JSON object matching this JSON Schema. "
            "Do not include prose or markdown fences outside the JSON object.\n"
            f"<json_schema>\n{schema_json}\n</json_schema>"
        )

        current_prompt = base_prompt
        last_error: Exception | None = None

        for attempt in range(max_retries + 1):
            raw_response = self.complete(
                system_prompt=system_prompt,
                user_prompt=current_prompt,
            )
            try:
                json_str = extract_json_object(raw_response)
                return schema.model_validate_json(json_str)
            except (ValueError, ValidationError, json.JSONDecodeError) as exc:
                last_error = exc
                if attempt < max_retries:
                    current_prompt = (
                        f"{base_prompt}\n\n"
                        "Your previous response could not be validated:\n"
                        f"{exc}\n\n"
                        f"Previous response:\n{raw_response[:2000]}\n\n"
                        "Fix the error and return ONLY the corrected valid JSON object."
                    )

        raise ValueError(
            f"Failed to produce valid {schema.__name__} JSON after "
            f"{max_retries + 1} attempts: {last_error}"
        ) from last_error