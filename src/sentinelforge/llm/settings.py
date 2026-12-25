"""Read a small, literal subset of .env without modifying the process environment."""

import os
import stat
from collections import ChainMap
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

from .contracts import LLMError

_LIMIT = 16_384


def read_environment(root: Path, environ: Mapping[str, str] | None = None) -> Mapping[str, str]:
    path = root / ".env"
    values: dict[str, str] = {}
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        raise LLMError("llm_env_unreadable") from None
    else:
        if (not stat.S_ISREG(metadata.st_mode)
                or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise LLMError("llm_env_unsafe")
        try:
            with path.open("rb") as stream:
                raw = stream.read(_LIMIT + 1)
            if len(raw) > _LIMIT:
                raise LLMError("llm_env_too_large")
            for line in raw.decode("utf-8-sig").splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                name, sep, value = line.partition("=")
                name, value = name.strip(), value.strip()
                if not sep or not name.isidentifier() or name in values:
                    raise LLMError("llm_env_invalid")
                if value.startswith(("'", '"')):
                    if len(value) < 2 or value[-1] != value[0]:
                        raise LLMError("llm_env_invalid")
                    value = value[1:-1]
                values[name] = value
        except (OSError, UnicodeError):
            raise LLMError("llm_env_unreadable") from None
    # Look up only the selected provider's credential. Never export file values.
    return ChainMap(os.environ if environ is None else environ, values)


class LLMSettings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    model: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$")
    external_enabled: bool = Field(default=False, strict=True)
    timeout_seconds: int = Field(default=30, ge=1, le=90)
    max_output_tokens: int = Field(default=1024, ge=64, le=4096)
    thinking_level: Literal["low", "medium", "high"] | None = None
    max_retries: int = Field(default=0, ge=0, le=2)
    api_key: SecretStr | None = Field(default=None, exclude=True, repr=False)

    @model_validator(mode="after")
    def check_credential(self) -> "LLMSettings":
        if self.api_key is not None:
            key = self.api_key.get_secret_value()
            if (not 1 <= len(key) <= 512 or not key.isascii() or not key.isprintable()
                    or " " in key or key == self.model):
                raise LLMError("llm_api_key_invalid")
        return self

    @classmethod
    def from_values(cls, values: Mapping[str, str], *, key_env: str | None,
                    default_model: str, configurable_model: bool = True) -> "LLMSettings":
        enabled = values.get("SENTINELFORGE_EXTERNAL_LLM_ENABLED", "false").lower()
        if enabled not in {"true", "false"}:
            raise LLMError("llm_config_invalid")
        key = values.get(key_env, "") if key_env else ""
        override = values.get("SENTINELFORGE_LLM_MODEL") if configurable_model else None
        try:
            return cls.model_validate({
                "model": override or default_model,
                "external_enabled": enabled == "true",
                "api_key": SecretStr(key) if key else None,
                "timeout_seconds": values.get("SENTINELFORGE_LLM_TIMEOUT_SECONDS", "30"),
                "max_output_tokens": values.get("SENTINELFORGE_LLM_MAX_OUTPUT_TOKENS", "1024"),
                "thinking_level": (values.get("SENTINELFORGE_LLM_THINKING_LEVEL") or None
                                   if configurable_model else None),
                "max_retries": values.get("SENTINELFORGE_LLM_MAX_RETRIES", "0"),
            })
        except ValidationError:
            raise LLMError("llm_config_invalid") from None
