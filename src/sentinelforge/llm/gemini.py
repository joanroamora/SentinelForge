"""Gemini Interactions REST adapter. One bounded, stateless HTTPS request."""

import json
from http.client import HTTPException, HTTPSConnection
from typing import Any

from .contracts import LLMError, Prompt, ProviderReply, TokenUsage
from .provider import LLMProvider
from .settings import LLMSettings

_RESPONSE_LIMIT = 65_536
_HTTP_ERRORS = {
    400: "llm_request_rejected",
    401: "llm_auth_failed",
    403: "llm_access_denied",
    404: "llm_model_unavailable",
    429: "llm_rate_limited",
    503: "llm_unavailable",
}
_STATUS_ERRORS = {
    "incomplete": "llm_incomplete",
    "failed": "llm_provider_failed",
    "cancelled": "llm_cancelled",
    "in_progress": "llm_in_progress",
    "requires_action": "llm_action_required",
    "requires_continuation": "llm_continuation_required",
}


class GeminiStatusError(LLMError):
    """Keep numeric usage when available, never raw text or continuation tokens."""

    def __init__(self, code: str, usage: TokenUsage | None) -> None:
        super().__init__(code)
        self.usage = usage


def _parse_response(raw: bytes) -> ProviderReply:
    if len(raw) > _RESPONSE_LIMIT:
        raise LLMError("llm_response_too_large")
    try:
        data = json.loads(raw.decode("utf-8"))
        usage = data.get("usage")
        counts = None if usage is None else TokenUsage(
            input_tokens=usage.get("total_input_tokens"),
            output_tokens=usage.get("total_output_tokens"),
            thought_tokens=usage.get("total_thought_tokens"),
            total_tokens=usage.get("total_tokens"),
        )
        if data["status"] != "completed":
            code = _STATUS_ERRORS.get(data["status"], "llm_invalid_response")
            raise GeminiStatusError(code, counts)
        # Skip internal thought steps. No tools, multiple answers or mixed modalities.
        steps = [s for s in data["steps"] if s["type"] != "thought"]
        if len(steps) != 1 or steps[0]["type"] != "model_output":
            raise LLMError("llm_invalid_response")
        part, = steps[0]["content"]
        if part["type"] != "text":
            raise LLMError("llm_invalid_response")
        return ProviderReply(text=part["text"], usage=counts)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise LLMError("llm_invalid_response") from None


class GeminiProvider(LLMProvider):
    name = "gemini"
    default_model = "gemini-helium"
    key_env = "GEMINI_API_KEY"

    def generate(self, prompt: Prompt, schema: dict[str, Any],
                 settings: LLMSettings) -> ProviderReply:
        if not settings.external_enabled:
            raise LLMError("llm_external_disabled")
        if not settings.api_key:
            raise LLMError("llm_api_key_missing")
        generation: dict[str, int | str] = {"max_output_tokens": settings.max_output_tokens}
        if settings.thinking_level:
            generation["thinking_level"] = settings.thinking_level
        body = json.dumps({
            "model": settings.model,
            "store": False,
            "system_instruction": prompt.instruction,
            "input": prompt.data,
            "generation_config": generation,
            "response_format": {
                "type": "text", "mime_type": "application/json", "schema": schema,
            },
        }).encode("utf-8")
        connection = HTTPSConnection("generativelanguage.googleapis.com",
                                     timeout=settings.timeout_seconds)
        try:
            connection.request("POST", "/v1beta/interactions", body=body, headers={
                "Content-Type": "application/json",
                "Api-Revision": "2026-05-20",
                "x-goog-api-key": settings.api_key.get_secret_value(),
            })
            with connection.getresponse() as response:
                if response.status != 200:
                    raise LLMError(_HTTP_ERRORS.get(response.status, "llm_http_error"))
                return _parse_response(response.read(_RESPONSE_LIMIT + 1))
        except TimeoutError:
            raise LLMError("llm_timeout") from None
        except (OSError, HTTPException):
            raise LLMError("llm_connection_failed") from None
        finally:
            connection.close()
