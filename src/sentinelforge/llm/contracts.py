"""Provider-independent contracts. Model output is never a verification decision."""

from typing import Generic, Literal, TypeVar

from pydantic import ConfigDict, Field

from ..contracts import Contract

T = TypeVar("T", bound=Contract)


class LLMError(Exception):
    """Stable codes only. Never include prompts, HTTP bodies or credentials."""


class Prompt(Contract):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)
    schema_version: Literal["1.0"] = "1.0"
    prompt_id: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")
    instruction: str = Field(min_length=1, max_length=2048, repr=False)
    data: str = Field(min_length=1, max_length=4096, repr=False)


class TokenUsage(Contract):
    model_config = ConfigDict(strict=True)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    thought_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)


class ProviderReply(Contract):
    """Internal envelope, validated against the caller's schema by the harness."""

    model_config = ConfigDict(hide_input_in_errors=True)
    text: str = Field(min_length=1, max_length=16_384, repr=False)
    usage: TokenUsage | None = None


class ProviderStatus(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["llm_status"] = "llm_status"
    provider: str
    model: str
    external: bool
    key_configured: bool | None
    blocked_reason: Literal["llm_external_disabled", "llm_api_key_missing"] | None


class LLMRun(Contract, Generic[T]):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["llm_run"] = "llm_run"
    provider: str
    model: str
    external: bool
    prompt_id: str
    verification_status: Literal["unverified"] = "unverified"
    attempts: int = Field(ge=1)
    elapsed_ms: int = Field(ge=0)
    usage: TokenUsage | None
    output: T
