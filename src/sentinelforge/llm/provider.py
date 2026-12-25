"""Extension point for trusted adapters. Every new provider is external by default."""

from abc import ABC, abstractmethod
from typing import Any

from ..contracts import Contract
from .contracts import Prompt, ProviderReply
from .settings import LLMSettings


class LLMProvider(ABC):
    name: str
    default_model: str
    key_env: str | None = None
    external = True
    configurable_model = True

    @abstractmethod
    def generate(self, prompt: Prompt, schema: dict[str, Any],
                 settings: LLMSettings) -> ProviderReply:
        """Perform one attempt. Do not retry or log the request/response."""


class MockProvider(LLMProvider):
    name = "mock"
    default_model = "fixture-v1"
    external = False
    configurable_model = False

    def __init__(self, response: Contract) -> None:
        self._reply = response.model_dump_json()

    def generate(self, prompt: Prompt, schema: dict[str, Any],
                 settings: LLMSettings) -> ProviderReply:
        return ProviderReply(text=self._reply)
