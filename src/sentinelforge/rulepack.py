"""Declarative, integrity-verified, updatable rulepack manager (offline-first).

Rulepacks are strictly declarative JSON data—never executable Python plugins.
Updates pass Pydantic contract validation, canonical SHA-256 verification, and
anti-ReDoS pattern checks before atomic activation with rollback support.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Literal, Self
from uuid import uuid4

from pydantic import AwareDatetime, Field, ValidationError, model_validator

from .contracts import Contract
from .local_source import LocalSourceError, _is_link, _load_local_data

RULEPACK_SCHEMA_VERSION = "1.0"
DEFAULT_RULEPACK_DIR = Path(".sentinelforge/rulepacks")
MAX_RULEPACK_BYTES = 512 * 1024
MAX_RULES_PER_PACK = 250
MAX_PATTERN_LENGTH = 240

RuleFamily = Literal[
    "F1_COMMAND_INJECTION",
    "F2_DYNAMIC_EXEC",
    "F3_UNSAFE_DESERIALIZATION",
    "F4_SQL_INJECTION",
    "F5_WEAK_CRYPTO_TLS",
    "F6_XSS_AND_MEMORY",
    "SEC_SECRETS",
    "INFRA_DOCKERFILE",
]
RuleSeverity = Literal["info", "warning", "high", "critical"]
RuleKind = Literal["python_ast", "treesitter_ast", "regex_secret", "dockerfile_rule"]

SUPPORTED_PYTHON_CHECKS = frozenset({
    "py_subprocess_shell_true",
    "py_os_command_exec",
    "py_dynamic_exec",
    "py_unsafe_deserialization",
    "py_sql_string_format",
    "py_weak_crypto_tls",
})
SUPPORTED_TREESITTER_CHECKS = frozenset({
    "js_command_exec",
    "js_dynamic_exec",
    "js_dom_xss_sink",
    "js_sql_concat",
    "js_weak_crypto_tls",
    "go_command_exec",
    "go_sql_concat",
    "go_weak_crypto_tls",
    "java_command_exec",
    "java_unsafe_deserialization",
    "java_sql_concat",
    "java_weak_crypto",
    "cs_command_exec",
    "cs_unsafe_deserialization",
    "cs_sql_concat",
    "cs_weak_crypto",
    "php_command_exec",
    "php_dynamic_exec",
    "php_unsafe_deserialization",
    "php_sql_concat",
    "php_weak_crypto",
    "rb_command_exec",
    "rb_dynamic_exec",
    "rb_unsafe_deserialization",
    "rb_weak_crypto",
    "rs_command_exec",
    "rs_unsafe_block",
    "cpp_command_exec",
    "cpp_unsafe_memory",
})
SUPPORTED_DOCKER_CHECKS = frozenset({
    "docker_unpinned_from",
    "docker_root_user",
    "docker_pipe_to_shell",
    "docker_secret_env_arg",
})

_UNSAFE_REGEX_HINTS = re.compile(
    r"\\[1-9]|"
    r"\(\?P=|"
    r"\(\?<[=!]|"
    r"\([^)]*[+*?]\)[+*?{]|"
    r"\([^)]*\|[^)]*\)[+*]|"
    r"(?:\.\*){2,}|"
    r"(?:\.\+){2,}"
)
_PACK_FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,120}\.json$")


class RulepackError(ValueError):
    """Stable error code for rulepack verification, installation, or rollback."""

    def __init__(self, code: str, http_status: int = 422) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(code)


def validate_regex_pattern(pattern: str) -> None:
    """Reject overly long, malformed, empty-matching, or catastrophic regex patterns."""
    if not pattern or len(pattern) > MAX_PATTERN_LENGTH:
        raise ValueError("rulepack_pattern_length_invalid")
    if _UNSAFE_REGEX_HINTS.search(pattern):
        raise ValueError("rulepack_pattern_redos_rejected")
    try:
        compiled = re.compile(pattern)
    except re.error as error:
        raise ValueError("rulepack_pattern_invalid") from error
    if compiled.search("") is not None:
        raise ValueError("rulepack_pattern_matches_empty")


class RuleDefinition(Contract):
    id: str = Field(pattern=r"^SF-[A-Z0-9]+-[0-9]{3}[A-Z]?$")
    family: RuleFamily
    cwe: str = Field(pattern=r"^CWE-[0-9]{1,4}$")
    owasp: str = Field(pattern=r"^A[0-9]{2}:202[1-9]$")
    severity: RuleSeverity
    kind: RuleKind
    languages: list[str] = Field(min_length=1, max_length=12)
    check: str = Field(min_length=3, max_length=64)
    pattern: str | None = Field(default=None, max_length=MAX_PATTERN_LENGTH)
    title: str = Field(min_length=3, max_length=140)
    message: str = Field(min_length=5, max_length=280)
    remediation: str = Field(min_length=5, max_length=280)
    enabled: bool = True

    @model_validator(mode="after")
    def check_kind_consistency(self) -> Self:
        if self.kind == "python_ast":
            if self.check not in SUPPORTED_PYTHON_CHECKS or self.pattern is not None:
                raise ValueError("rulepack_invalid_python_rule")
        elif self.kind == "treesitter_ast":
            if self.check not in SUPPORTED_TREESITTER_CHECKS or self.pattern is not None:
                raise ValueError("rulepack_invalid_treesitter_rule")
        elif self.kind == "dockerfile_rule":
            if self.check not in SUPPORTED_DOCKER_CHECKS or self.pattern is not None:
                raise ValueError("rulepack_invalid_docker_rule")
        elif self.kind == "regex_secret":
            if self.check != "regex_match" or self.pattern is None:
                raise ValueError("rulepack_invalid_secret_rule")
            validate_regex_pattern(self.pattern)
        return self


def compute_rulepack_sha256(payload: dict) -> str:
    """Compute canonical SHA-256 over immutable rulepack identity and rule definitions."""
    body = {
        "schema_version": payload["schema_version"],
        "pack_id": payload["pack_id"],
        "pack_version": payload["pack_version"],
        "source": payload["source"],
        "description": payload["description"],
        "rules": payload["rules"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def seal_rulepack_payload(payload: dict) -> dict:
    """Return a copy of a rulepack dict with its verified canonical pack_sha256."""
    sealed = dict(payload)
    sealed["pack_sha256"] = compute_rulepack_sha256(sealed)
    RulepackManifest.model_validate(sealed)
    return sealed


class RulepackManifest(Contract):
    schema_version: Literal["1.0"] = RULEPACK_SCHEMA_VERSION
    pack_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,63}$")
    pack_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?$")
    created_at: AwareDatetime
    source: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=5, max_length=300)
    rules: list[RuleDefinition] = Field(min_length=1, max_length=MAX_RULES_PER_PACK)
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def verify_integrity_and_uniqueness(self) -> Self:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rulepack_duplicate_rule_id")
        expected = compute_rulepack_sha256(self.model_dump(mode="json"))
        if self.pack_sha256 != expected:
            raise ValueError("rulepack_sha256_mismatch")
        return self

    def enabled_rules(self, *, kind: RuleKind | None = None) -> list[RuleDefinition]:
        return [
            rule for rule in self.rules
            if rule.enabled and (kind is None or rule.kind == kind)
        ]

    def rules_by_family(self) -> dict[str, int]:
        counts = Counter(rule.family for rule in self.rules if rule.enabled)
        return dict(sorted(counts.items()))


class RulepackStatus(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["rulepack_status"] = "rulepack_status"
    active_source: Literal["builtin", "installed"]
    pack_id: str
    pack_version: str
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source: str
    total_rules: int = Field(ge=1, strict=True)
    enabled_rules: int = Field(ge=0, strict=True)
    rules_by_family: dict[str, int] = Field(default_factory=dict)
    active_rule_ids: list[str] = Field(default_factory=list)
    installed_versions: list[str] = Field(default_factory=list)
    can_rollback: bool = False
    rollback_target: str | None = None


class RulepackVerifyReceipt(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["rulepack_verify"] = "rulepack_verify"
    source_label: str
    valid: Literal[True] = True
    pack_id: str
    pack_version: str
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    total_rules: int = Field(ge=1, strict=True)
    enabled_rules: int = Field(ge=0, strict=True)
    rules_by_family: dict[str, int] = Field(default_factory=dict)


class RulepackActionReceipt(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["rulepack_install", "rulepack_rollback"]
    action: Literal["installed", "already_active", "rolled_back"]
    previous_version: str | None = None
    status: RulepackStatus


class _StoreState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    active_file: str | None = None
    history: list[str | None] = Field(default_factory=list, max_length=32)


def load_builtin_rulepack() -> RulepackManifest:
    """Load and verify the packaged declarative rulepack (offline, zero network)."""
    raw = resources.files("sentinelforge.data").joinpath("rulepack_v1.json").read_bytes()
    return parse_rulepack_bytes(raw)


def parse_rulepack_bytes(raw: bytes) -> RulepackManifest:
    """Validate untrusted JSON bytes strictly against schema, SHA-256, and anti-ReDoS rules."""
    if len(raw) > MAX_RULEPACK_BYTES:
        raise RulepackError("rulepack_too_large", 413)
    try:
        text = raw.decode("utf-8-sig")
        data = json.loads(text)
    except (UnicodeDecodeError, ValueError) as error:
        raise RulepackError("rulepack_invalid_json", 422) from error
    if not isinstance(data, dict):
        raise RulepackError("rulepack_invalid_schema", 422)
    try:
        return RulepackManifest.model_validate(data)
    except ValidationError as error:
        text_err = str(error)
        for code in (
            "rulepack_sha256_mismatch",
            "rulepack_duplicate_rule_id",
            "rulepack_pattern_redos_rejected",
            "rulepack_pattern_invalid",
            "rulepack_pattern_matches_empty",
            "rulepack_pattern_length_invalid",
            "rulepack_invalid_python_rule",
            "rulepack_invalid_treesitter_rule",
            "rulepack_invalid_docker_rule",
            "rulepack_invalid_secret_rule",
        ):
            if code in text_err:
                raise RulepackError(code, 422) from error
        raise RulepackError("rulepack_invalid_schema", 422) from error


def _atomic_write(destination: Path, content: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.parent / f".tmp-{uuid4().hex}"
    try:
        with tmp.open("wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, destination)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


class RulepackManager:
    """Manages active declarative rulepacks with local versioned staging and atomic rollback."""

    def __init__(self, store_dir: str | Path | None = None) -> None:
        configured = store_dir or os.environ.get("SENTINELFORGE_RULEPACK_DIR")
        self.store_dir = Path(configured) if configured else DEFAULT_RULEPACK_DIR

    @property
    def _state_path(self) -> Path:
        return self.store_dir / "state.json"

    def _read_state(self) -> _StoreState:
        if not self._state_path.exists():
            return _StoreState()
        try:
            meta = self._state_path.lstat()
            if _is_link(meta) or meta.st_size > 65_536:
                raise RulepackError("rulepack_store_corrupted", 500)
            return _StoreState.model_validate_json(self._state_path.read_bytes())
        except RulepackError:
            raise
        except (OSError, ValidationError, ValueError) as error:
            raise RulepackError("rulepack_store_corrupted", 500) from error

    def _write_state(self, state: _StoreState) -> None:
        data = (state.model_dump_json(indent=2) + "\n").encode("utf-8")
        _atomic_write(self._state_path, data)

    def _load_installed_file(self, filename: str) -> RulepackManifest:
        if not _PACK_FILENAME_RE.fullmatch(filename):
            raise RulepackError("rulepack_store_corrupted", 500)
        path = self.store_dir / filename
        try:
            meta = path.lstat()
            if _is_link(meta) or meta.st_size > MAX_RULEPACK_BYTES:
                raise RulepackError("rulepack_store_corrupted", 500)
            raw = path.read_bytes()
        except RulepackError:
            raise
        except OSError as error:
            raise RulepackError("rulepack_store_corrupted", 500) from error
        try:
            return parse_rulepack_bytes(raw)
        except RulepackError as error:
            raise RulepackError("rulepack_store_corrupted", 500) from error

    def load_active(self) -> tuple[RulepackManifest, Literal["builtin", "installed"]]:
        state = self._read_state()
        if state.active_file is None:
            return load_builtin_rulepack(), "builtin"
        return self._load_installed_file(state.active_file), "installed"

    def _describe_target(self, target: str | None) -> str:
        if target is None:
            builtin = load_builtin_rulepack()
            return f"builtin:{builtin.pack_id}@{builtin.pack_version}"
        manifest = self._load_installed_file(target)
        return f"installed:{manifest.pack_id}@{manifest.pack_version}"

    def _installed_versions(self) -> list[str]:
        if not self.store_dir.is_dir():
            return []
        found: list[str] = []
        for entry in sorted(self.store_dir.iterdir(), key=lambda p: p.name):
            if entry.name == "state.json" or not _PACK_FILENAME_RE.fullmatch(entry.name):
                continue
            found.append(entry.name)
        return found

    def status(self) -> RulepackStatus:
        state = self._read_state()
        pack, active_source = self.load_active()
        enabled = pack.enabled_rules()
        rollback_target = None
        if state.history:
            try:
                rollback_target = self._describe_target(state.history[-1])
            except RulepackError:
                rollback_target = None
        return RulepackStatus(
            active_source=active_source,
            pack_id=pack.pack_id,
            pack_version=pack.pack_version,
            pack_sha256=pack.pack_sha256,
            source=pack.source,
            total_rules=len(pack.rules),
            enabled_rules=len(enabled),
            rules_by_family=pack.rules_by_family(),
            active_rule_ids=[rule.id for rule in enabled],
            installed_versions=self._installed_versions(),
            can_rollback=rollback_target is not None,
            rollback_target=rollback_target,
        )

    def verify_file(self, root: Path, relative_path: str) -> RulepackVerifyReceipt:
        try:
            label, raw = _load_local_data(
                root, relative_path, suffix=".json", max_bytes=MAX_RULEPACK_BYTES
            )
        except LocalSourceError as error:
            status = (
                413 if error.code == "source_too_large"
                else 404 if error.code == "source_not_found" else 422
            )
            raise RulepackError(error.code, status) from error
        pack = parse_rulepack_bytes(raw)
        return RulepackVerifyReceipt(
            source_label=label,
            pack_id=pack.pack_id,
            pack_version=pack.pack_version,
            pack_sha256=pack.pack_sha256,
            total_rules=len(pack.rules),
            enabled_rules=len(pack.enabled_rules()),
            rules_by_family=pack.rules_by_family(),
        )

    def install_file(self, root: Path, relative_path: str) -> RulepackActionReceipt:
        try:
            _, raw = _load_local_data(
                root, relative_path, suffix=".json", max_bytes=MAX_RULEPACK_BYTES
            )
        except LocalSourceError as error:
            status = (
                413 if error.code == "source_too_large"
                else 404 if error.code == "source_not_found" else 422
            )
            raise RulepackError(error.code, status) from error
        pack = parse_rulepack_bytes(raw)
        current_pack, _ = self.load_active()
        state = self._read_state()
        if current_pack.pack_sha256 == pack.pack_sha256:
            return RulepackActionReceipt(
                report_type="rulepack_install",
                action="already_active",
                previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
                status=self.status(),
            )
        filename = f"{pack.pack_id}-{pack.pack_version}-{pack.pack_sha256[:12]}.json"
        canonical_bytes = (pack.model_dump_json(indent=2) + "\n").encode("utf-8")
        _atomic_write(self.store_dir / filename, canonical_bytes)
        new_history = [*state.history, state.active_file][-32:]
        self._write_state(_StoreState(active_file=filename, history=new_history))
        return RulepackActionReceipt(
            report_type="rulepack_install",
            action="installed",
            previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
            status=self.status(),
        )

    def rollback(self) -> RulepackActionReceipt:
        state = self._read_state()
        if not state.history:
            raise RulepackError("rulepack_rollback_unavailable", 409)
        current_pack, _ = self.load_active()
        previous_file = state.history[-1]
        if previous_file is not None:
            # Verify integrity of rollback target before switching pointer.
            self._load_installed_file(previous_file)
        self._write_state(_StoreState(active_file=previous_file, history=state.history[:-1]))
        return RulepackActionReceipt(
            report_type="rulepack_rollback",
            action="rolled_back",
            previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
            status=self.status(),
        )


def load_active_rulepack(store_dir: str | Path | None = None) -> RulepackManifest:
    """Convenience helper used by project scanning to resolve the active rulepack."""
    pack, _ = RulepackManager(store_dir).load_active()
    return pack
