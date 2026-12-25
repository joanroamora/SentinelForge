"""Optional LLM harness. Importing the module reads no secrets and opens no connections."""

from ..contracts import Contract
from .contracts import LLMError, LLMRun, Prompt, ProviderReply, ProviderStatus, TokenUsage
from .gemini import GeminiProvider
from .harness import LLMHarness
from .provider import LLMProvider, MockProvider
from .settings import LLMSettings

__all__ = [
    "GeminiProvider", "LLMError", "LLMHarness", "LLMProvider", "LLMRun", "LLMSettings",
    "MockProvider", "Prompt", "ProviderReply", "ProviderStatus", "TokenUsage",
    "configured_harness",
]


def configured_harness(fixture: Contract, provider: str | None = None) -> LLMHarness:
    """Register trusted adapters once for every task, with a task-specific local reply."""
    return LLMHarness.from_environment([MockProvider(fixture), GeminiProvider()], provider=provider)
