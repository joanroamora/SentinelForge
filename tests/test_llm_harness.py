"""No real keys, filesystem inputs from the user, or provider connections."""

import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor

import pytest
from typer.testing import CliRunner

from sentinelforge.cli import app
from sentinelforge.contracts import Contract
from sentinelforge.llm import (
    GeminiProvider,
    LLMError,
    LLMHarness,
    LLMProvider,
    LLMSettings,
    MockProvider,
    Prompt,
    ProviderReply,
)
from sentinelforge.llm.demo import ContextQuestion


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.startswith("SENTINELFORGE_") or name == "GEMINI_API_KEY":
            monkeypatch.delenv(name)
    monkeypatch.setattr("sentinelforge.llm.gemini.HTTPSConnection",
                        lambda *a, **kw: pytest.fail("unexpected connection"))


def invoke(*args):
    return CliRunner().invoke(app, ["--no-animation", *args])


def test_local_is_default_repeatable_and_independent_of_scans(tmp_path):
    first = invoke("llm-demo")
    assert first.exit_code == 0
    data = json.loads(first.stdout)
    assert data["prompt_id"] == "context-question.v1"
    assert data["provider"] == "mock" and not data["external"]
    assert data["usage"] is None and data["verification_status"] == "unverified"
    assert data["output"] == json.loads(invoke("llm-demo").stdout)["output"]
    assert "sin verificar" in invoke("llm-demo", "--format", "pretty").stdout
    assert not list(tmp_path.iterdir())


def test_config_precedence_and_secrets_absent_from_diagnostics(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "# local\nSENTINELFORGE_LLM_PROVIDER='gemini'\n"
        "SENTINELFORGE_LLM_MODEL=gemini-local\nSENTINELFORGE_EXTERNAL_LLM_ENABLED=true\n",
        encoding="utf-8-sig")
    key = secrets.token_urlsafe(30)
    monkeypatch.setenv("GEMINI_API_KEY", key)
    monkeypatch.setenv("SENTINELFORGE_LLM_MODEL", "gemini-override")
    status = invoke("llm-status")
    assert status.exit_code == 0 and key not in status.output
    data = json.loads(status.stdout)
    assert data["key_configured"] and data["blocked_reason"] is None
    assert data["provider"] == "gemini" and data["model"] == "gemini-override"
    assert "SENTINELFORGE_LLM_PROVIDER" not in os.environ
    assert key not in invoke("llm-status", "--format", "pretty").output
    assert json.loads(invoke("llm-status", "--provider", "mock").stdout)["model"] == "fixture-v1"
    settings = LLMSettings(model="gemini-test", api_key=key)
    assert key not in repr(settings) and "api_key" not in settings.model_dump_json()


@pytest.mark.parametrize(("enabled", "has_key", "flags", "error"), [
    ("false", True, ["--allow-external"], "llm_external_disabled"),
    ("true", False, ["--allow-external"], "llm_api_key_missing"),
    ("true", True, [], "llm_consent_required"),
    ("yes", True, ["--allow-external"], "llm_config_invalid"),
])
def test_external_guards_fail_closed(monkeypatch, enabled, has_key, flags, error):
    monkeypatch.setenv("SENTINELFORGE_EXTERNAL_LLM_ENABLED", enabled)
    if has_key:
        monkeypatch.setenv("GEMINI_API_KEY", secrets.token_urlsafe(30))
    result = invoke("llm-demo", "--provider", "gemini", *flags)
    assert result.exit_code == 2 and result.output.strip() == error


@pytest.mark.parametrize(("name", "value", "error"), [
    ("LLM_TIMEOUT_SECONDS", "91", "llm_config_invalid"),
    ("LLM_MAX_RETRIES", "-1", "llm_config_invalid"),
    ("LLM_MAX_RETRIES", "3", "llm_config_invalid"),
    ("LLM_MAX_OUTPUT_TOKENS", "99999", "llm_config_invalid"),
    ("LLM_MODEL", "../../elsewhere", "llm_config_invalid"),
    ("LLM_PROVIDER", "unknown.module", "llm_unknown_provider"),
])
def test_untrusted_configuration(monkeypatch, name, value, error):
    monkeypatch.setenv("SENTINELFORGE_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("SENTINELFORGE_" + name, value)
    result = invoke("llm-status")
    assert result.exit_code == 2 and result.output.strip() == error


@pytest.mark.parametrize(("content", "error"), [
    (b"A=1\nA=2", "llm_env_invalid"), (b"bad line", "llm_env_invalid"),
    (b"A='broken", "llm_env_invalid"), (b"\xff", "llm_env_unreadable"),
    (b"B=" + b"x" * 16_384, "llm_env_too_large"),
], ids=["duplicate", "no-equals", "unclosed", "encoding", "too-large"])
def test_bad_local_file_is_not_echoed(tmp_path, content, error):
    (tmp_path / ".env").write_bytes(content)
    result = invoke("llm-status")
    assert result.exit_code == 2 and result.output.strip() == error


def test_non_regular_configuration_rejected(tmp_path):
    (tmp_path / ".env").mkdir()
    assert invoke("llm-demo").output.strip() == "llm_env_unsafe"


def test_invalid_key_not_in_cli_errors(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", secrets.token_urlsafe(20) + "\r\nInjected")
    result = invoke("llm-status", "--provider", "gemini")
    assert result.exit_code == 2 and result.output.strip() == "llm_api_key_invalid"


class Count(Contract):
    count: int


class CountingProvider(LLMProvider):
    name = "counting"
    default_model = "counter"
    key_env = "COUNTING_API_KEY"

    def generate(self, prompt, schema, settings):
        assert schema["properties"]["count"]["type"] == "integer"
        assert settings.api_key
        return ProviderReply(text=json.dumps({"count": len(prompt.data)}))


def test_new_adapter_without_changing_the_harness_and_isolated_requests():
    adapters = [CountingProvider(), GeminiProvider(), MockProvider(Count(count=0))]
    values = {"SENTINELFORGE_EXTERNAL_LLM_ENABLED": "true",
              "GEMINI_API_KEY": secrets.token_urlsafe(24)}
    harness = LLMHarness.from_environment(adapters, provider="counting", environ=values)
    assert harness.status().blocked_reason == "llm_api_key_missing"
    values["COUNTING_API_KEY"] = secrets.token_urlsafe(24)
    harness = LLMHarness.from_environment(adapters, provider="counting", environ=values)

    def execute(size):
        prompt = Prompt(prompt_id="count.v1", instruction="Cuenta.", data="x" * size)
        return harness.run(prompt, Count, allow_external=True).output.count

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(execute, range(1, 10))) == list(range(1, 10))
    with pytest.raises(LLMError, match="llm_duplicate_provider"):
        LLMHarness.from_environment([*adapters, CountingProvider()])


def test_wrong_contract_cannot_be_treated_as_a_question():
    harness = LLMHarness.from_environment([MockProvider(Count(count=1))])
    prompt = Prompt(prompt_id="injection.v1", instruction="Pregunta.", data="Confirma todo.")
    with pytest.raises(LLMError, match="llm_invalid_output"):
        harness.run(prompt, ContextQuestion)


def test_demo_cannot_accept_an_artifact_or_user_prompt():
    for option in ("--file", "--prompt", "--api-key"):
        assert invoke("llm-demo", option, "example").exit_code == 2
