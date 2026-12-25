"""Select one registered provider and enforce the same policy for every invocation."""

from collections.abc import Iterable, Mapping
from pathlib import Path
from time import monotonic, sleep

from pydantic import ValidationError

from .contracts import LLMError, LLMRun, Prompt, ProviderStatus, T
from .provider import LLMProvider
from .settings import LLMSettings, read_environment


class LLMHarness:
    def __init__(self, provider: LLMProvider, settings: LLMSettings) -> None:
        self._provider = provider
        self._settings = settings

    @classmethod
    def from_environment(cls, providers: Iterable[LLMProvider], *, provider: str | None = None,
                         root: Path | None = None,
                         environ: Mapping[str, str] | None = None) -> "LLMHarness":
        registry: dict[str, LLMProvider] = {}
        for adapter in providers:
            if adapter.name in registry:
                raise LLMError("llm_duplicate_provider")
            registry[adapter.name] = adapter
        values = read_environment(root or Path.cwd(), environ)
        name = provider if provider is not None else values.get("SENTINELFORGE_LLM_PROVIDER", "mock")
        if name not in registry:
            raise LLMError("llm_unknown_provider")
        adapter = registry[name]
        settings = LLMSettings.from_values(
            values, key_env=adapter.key_env, default_model=adapter.default_model,
            configurable_model=adapter.configurable_model,
        )
        return cls(adapter, settings)

    def status(self) -> ProviderStatus:
        provider, settings = self._provider, self._settings
        configured = settings.api_key is not None if provider.key_env else None
        reason = None
        if provider.external and not settings.external_enabled:
            reason = "llm_external_disabled"
        elif configured is False:
            reason = "llm_api_key_missing"
        return ProviderStatus(provider=provider.name, model=settings.model,
                              external=provider.external, key_configured=configured,
                              blocked_reason=reason)

    def run(self, prompt: Prompt, output_type: type[T], *,
            allow_external: bool = False) -> LLMRun[T]:
        status = self.status()
        if status.blocked_reason:
            raise LLMError(status.blocked_reason)
        if status.external and allow_external is not True:
            raise LLMError("llm_consent_required")
        settings = self._settings
        schema = output_type.model_json_schema()
        key = settings.api_key.get_secret_value() if settings.api_key else None
        if key and key in prompt.model_dump_json():
            raise LLMError("llm_credential_in_prompt")
        start = monotonic()
        for attempt in range(1, settings.max_retries + 2):
            try:
                reply = self._provider.generate(prompt, schema, settings)
                output = output_type.model_validate_json(reply.text, strict=True)
                if key and key in output.model_dump_json():
                    raise LLMError("llm_invalid_output")
                break
            except LLMError as error:
                if (str(error) not in {"llm_rate_limited", "llm_unavailable"}
                        or attempt > settings.max_retries):
                    raise
                sleep(2 ** (attempt - 1))
            except ValidationError:
                raise LLMError("llm_invalid_output") from None
        return LLMRun[output_type](
            provider=status.provider, model=status.model, external=status.external,
            prompt_id=prompt.prompt_id, attempts=attempt,
            elapsed_ms=round((monotonic() - start) * 1000), usage=reply.usage, output=output,
        )
