"""Rulepack-driven local static detectors: Python AST F1-F5, redacted secrets, and Dockerfile.

Every finding is emitted as an unverified static signal with CWE/OWASP metadata,
exact source coordinates, and deterministic fingerprints. Matched secret values
are strictly redacted and NEVER included in messages, fingerprints, or storage.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError

from .contracts import Contract
from .local_scan import (
    MAX_WORKER_OUTPUT_BYTES,
    WORKER_TIMEOUT_SECONDS,
    LocalScanError,
    scan_source_bytes,
)
from .local_source import MAX_SOURCE_BYTES
from .rulepack import RuleDefinition, RuleFamily, RulepackManifest, RuleSeverity

MAX_SECRET_SIGNALS_PER_FILE = 50
MAX_SECRET_LINE_CHARS = 4096

_PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:sh|bash|ash|zsh|dash)\b",
    re.IGNORECASE,
)
_SENSITIVE_DOCKER_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|AUTH_KEY)(?:$|_)",
    re.IGNORECASE,
)
_DOCKER_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]+>|changeme|placeholder|example|none|null|false|true|0)$",
    re.IGNORECASE,
)


class ProjectSignal(Contract):
    """Generalized static security signal produced under a versioned declarative rulepack."""

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    rule_id: str = Field(pattern=r"^SF-[A-Z0-9]+-[0-9]{3}[A-Z]?$")
    family: RuleFamily
    cwe: str = Field(pattern=r"^CWE-[0-9]{1,4}$")
    owasp: str = Field(pattern=r"^A[0-9]{2}:202[1-9]$")
    severity: RuleSeverity
    verification_status: Literal["unverified"] = "unverified"
    message: str
    remediation: str
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    line: int = Field(ge=1, strict=True)
    column: int = Field(ge=1, strict=True)
    end_line: int = Field(ge=1, strict=True)
    end_column: int = Field(ge=1, strict=True)
    call: str


class _PyWorkerSignal(Contract):
    check: str
    call: str
    line: int = Field(ge=1, strict=True)
    column: int = Field(ge=1, strict=True)
    end_line: int = Field(ge=1, strict=True)
    end_column: int = Field(ge=1, strict=True)


class _PyWorkerResult(Contract):
    signals: list[_PyWorkerSignal] = Field(max_length=100)
    error: Literal[
        "source_too_large",
        "invalid_encoding",
        "invalid_python",
        "source_too_complex",
        "too_many_findings",
        "parser_failed",
    ] | None


TREESITTER_LANGUAGES: tuple[str, ...] = (
    "javascript",
    "typescript",
    "java",
    "go",
    "csharp",
    "php",
    "ruby",
    "rust",
    "cpp",
)


def _grammar_key_for_path(language: str, relative_path: str) -> str:
    lower = relative_path.lower()
    if language == "typescript" and lower.endswith(".tsx"):
        return "tsx"
    if language == "cpp" and lower.endswith((".c", ".h")):
        return "c"
    return language


def _fingerprint(parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()


def _signal_from_rule(
    *,
    rule: RuleDefinition,
    pack_sha256: str,
    relative_path: str,
    source_sha256: str,
    line: int,
    column: int,
    end_line: int,
    end_column: int,
    call: str,
    override_message: str | None = None,
) -> ProjectSignal:
    fp = _fingerprint([
        pack_sha256,
        rule.id,
        relative_path,
        source_sha256,
        line,
        column,
        end_line,
        end_column,
        call,
    ])
    return ProjectSignal(
        fingerprint=fp,
        rule_id=rule.id,
        family=rule.family,
        cwe=rule.cwe,
        owasp=rule.owasp,
        severity=rule.severity,
        message=override_message or rule.message,
        remediation=rule.remediation,
        source_sha256=source_sha256,
        line=line,
        column=column,
        end_line=end_line,
        end_column=end_column,
        call=call,
    )


def _valid_span(lines: list[str], line: int, col: int, end_line: int, end_col: int) -> bool:
    if end_line < line or line > len(lines) or end_line > len(lines):
        return False
    if col > len(lines[line - 1].encode("utf-8")) + 1:
        return False
    if end_col > len(lines[end_line - 1].encode("utf-8")) + 1:
        return False
    return not (line == end_line and end_col <= col)


def scan_python_with_rulepack(
    relative_path: str, content: bytes, rulepack: RulepackManifest
) -> tuple[Literal["COMPLETED", "ERROR"], list[ProjectSignal], list[LocalScanError]]:
    """Run all enabled Python AST checks from the active rulepack in isolated -I -S workers."""
    py_rules = rulepack.enabled_rules(kind="python_ast")
    if not py_rules:
        return "COMPLETED", [], []
    by_check = {rule.check: rule for rule in py_rules}
    source_sha = hashlib.sha256(content).hexdigest()
    signals: list[ProjectSignal] = []

    # 1. Reuse the gold-standard SF-PY-001 isolated worker when enabled.
    sf_py_001 = by_check.get("py_subprocess_shell_true")
    if sf_py_001 is not None:
        base = scan_source_bytes(relative_path, content)
        if base.status == "ERROR":
            return "ERROR", [], base.errors
        for sig in base.signals:
            signals.append(
                _signal_from_rule(
                    rule=sf_py_001,
                    pack_sha256=rulepack.pack_sha256,
                    relative_path=relative_path,
                    source_sha256=source_sha,
                    line=sig.line,
                    column=sig.column,
                    end_line=sig.end_line,
                    end_column=sig.end_column,
                    call=sig.call,
                    override_message=sig.message,
                )
            )

    # 2. Run additional F1-F5 AST checks in isolated -I -S subprocess.
    extra_checks = sorted(k for k in by_check if k != "py_subprocess_shell_true")
    if not extra_checks:
        return "COMPLETED", signals, []
    if len(content) > MAX_SOURCE_BYTES:
        return "ERROR", [], [LocalScanError(code="source_too_large")]

    try:
        process = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                str(Path(__file__).with_name("_py_rules_worker.py")),
                ",".join(extra_checks),
            ],
            input=content,
            capture_output=True,
            timeout=WORKER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "ERROR", [], [LocalScanError(code="parser_timeout")]
    except OSError:
        return "ERROR", [], [LocalScanError(code="parser_unavailable")]

    if process.returncode != 0 or len(process.stdout) > MAX_WORKER_OUTPUT_BYTES:
        return "ERROR", [], [LocalScanError(code="parser_failed")]
    try:
        worker_result = _PyWorkerResult.model_validate_json(process.stdout)
    except (ValidationError, ValueError):
        return "ERROR", [], [LocalScanError(code="parser_invalid_output")]
    if worker_result.error is not None:
        return "ERROR", [], [LocalScanError(code=worker_result.error)]

    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        return "ERROR", [], [LocalScanError(code="invalid_encoding")]
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    for obs in worker_result.signals:
        rule = by_check.get(obs.check)
        if rule is None:
            continue
        if not _valid_span(lines, obs.line, obs.column, obs.end_line, obs.end_column):
            return "ERROR", [], [LocalScanError(code="parser_invalid_output")]
        signals.append(
            _signal_from_rule(
                rule=rule,
                pack_sha256=rulepack.pack_sha256,
                relative_path=relative_path,
                source_sha256=source_sha,
                line=obs.line,
                column=obs.column,
                end_line=obs.end_line,
                end_column=obs.end_column,
                call=obs.call,
            )
        )

    signals.sort(key=lambda s: (s.line, s.column, s.rule_id))
    return "COMPLETED", signals, []


def scan_treesitter_with_rulepack(
    language: str, relative_path: str, content: bytes, rulepack: RulepackManifest
) -> tuple[Literal["COMPLETED", "ERROR"], list[ProjectSignal], list[LocalScanError]]:
    """Run enabled Tree-sitter AST checks for one language in an isolated ``python -I`` worker."""
    ts_rules = [
        rule
        for rule in rulepack.enabled_rules(kind="treesitter_ast")
        if language in rule.languages
    ]
    if not ts_rules:
        return "COMPLETED", [], []
    if len(content) > MAX_SOURCE_BYTES:
        return "ERROR", [], [LocalScanError(code="source_too_large")]

    by_check = {rule.check: rule for rule in ts_rules}
    grammar_key = _grammar_key_for_path(language, relative_path)
    source_sha = hashlib.sha256(content).hexdigest()

    try:
        process = subprocess.run(
            [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("_ts_rules_worker.py")),
                grammar_key,
                ",".join(sorted(by_check)),
            ],
            input=content,
            capture_output=True,
            timeout=WORKER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "ERROR", [], [LocalScanError(code="parser_timeout")]
    except OSError:
        return "ERROR", [], [LocalScanError(code="parser_unavailable")]

    if process.returncode != 0 or len(process.stdout) > MAX_WORKER_OUTPUT_BYTES:
        return "ERROR", [], [LocalScanError(code="parser_failed")]
    try:
        worker_result = _PyWorkerResult.model_validate_json(process.stdout)
    except (ValidationError, ValueError):
        return "ERROR", [], [LocalScanError(code="parser_invalid_output")]
    if worker_result.error is not None:
        return "ERROR", [], [LocalScanError(code=worker_result.error)]

    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        return "ERROR", [], [LocalScanError(code="invalid_encoding")]
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    signals: list[ProjectSignal] = []
    for obs in worker_result.signals:
        rule = by_check.get(obs.check)
        if rule is None:
            continue
        if not _valid_span(lines, obs.line, obs.column, obs.end_line, obs.end_column):
            return "ERROR", [], [LocalScanError(code="parser_invalid_output")]
        signals.append(
            _signal_from_rule(
                rule=rule,
                pack_sha256=rulepack.pack_sha256,
                relative_path=relative_path,
                source_sha256=source_sha,
                line=obs.line,
                column=obs.column,
                end_line=obs.end_line,
                end_column=obs.end_column,
                call=obs.call,
            )
        )

    signals.sort(key=lambda s: (s.line, s.column, s.rule_id))
    return "COMPLETED", signals, []


def scan_secrets_with_rulepack(
    relative_path: str, content: bytes, rulepack: RulepackManifest
) -> list[ProjectSignal]:
    """Detect credential patterns across all text languages while strictly redacting values."""
    if not content or b"\x00" in content:
        return []
    secret_rules = rulepack.enabled_rules(kind="regex_secret")
    if not secret_rules:
        return []
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return []

    compiled = [(rule, re.compile(rule.pattern)) for rule in secret_rules if rule.pattern]
    source_sha = hashlib.sha256(content).hexdigest()
    signals: list[ProjectSignal] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        bounded = line[:MAX_SECRET_LINE_CHARS]
        for rule, regex in compiled:
            for match in regex.finditer(bounded):
                # Never copy or hash match.group(0); emit redacted marker and coordinates only.
                start_col = match.start() + 1
                end_col = match.end() + 1
                signals.append(
                    _signal_from_rule(
                        rule=rule,
                        pack_sha256=rulepack.pack_sha256,
                        relative_path=relative_path,
                        source_sha256=source_sha,
                        line=lineno,
                        column=start_col,
                        end_line=lineno,
                        end_column=max(start_col + 1, end_col),
                        call=f"secret:{rule.id}[REDACTED]",
                    )
                )
                if len(signals) >= MAX_SECRET_SIGNALS_PER_FILE:
                    signals.sort(key=lambda s: (s.line, s.column, s.rule_id))
                    return signals

    signals.sort(key=lambda s: (s.line, s.column, s.rule_id))
    return signals


def _dockerfile_logical_instructions(text: str) -> list[tuple[int, int, str, str]]:
    """Parse Dockerfile lines into (start_line, end_line, keyword_upper, arguments)."""
    raw_lines = text.splitlines()
    instructions: list[tuple[int, int, str, str]] = []
    idx = 0
    while idx < len(raw_lines):
        line = raw_lines[idx].strip()
        start_line = idx + 1
        if not line or line.startswith("#"):
            idx += 1
            continue
        parts = [line]
        end_line = start_line
        while parts[-1].endswith("\\") and idx + 1 < len(raw_lines):
            parts[-1] = parts[-1][:-1].rstrip()
            idx += 1
            nxt = raw_lines[idx].strip()
            end_line = idx + 1
            if nxt.startswith("#"):
                continue
            parts.append(nxt)
        joined = " ".join(part for part in parts if part)
        tokens = joined.split(None, 1)
        if tokens:
            keyword = tokens[0].upper()
            args = tokens[1].strip() if len(tokens) > 1 else ""
            instructions.append((start_line, end_line, keyword, args))
        idx += 1
    return instructions


def _has_sensitive_assignment(keyword: str, args: str) -> bool:
    if keyword == "ARG":
        if "=" not in args:
            return False
        key, _, val = args.partition("=")
        val = val.strip().strip("'\"")
        return bool(
            _SENSITIVE_DOCKER_KEY_RE.search(key.strip())
            and val
            and not _DOCKER_PLACEHOLDER_RE.match(val)
        )
    # ENV supports both `ENV KEY=val KEY2=val2` and legacy `ENV KEY val`.
    if "=" in args:
        for pair in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S+)", args):
            key = pair.group(1)
            val = pair.group(2).strip().strip("'\"")
            if (
                _SENSITIVE_DOCKER_KEY_RE.search(key)
                and val
                and not _DOCKER_PLACEHOLDER_RE.match(val)
            ):
                return True
        return False
    parts = args.split(None, 1)
    if len(parts) == 2:
        key, val = parts[0], parts[1].strip().strip("'\"")
        return bool(
            _SENSITIVE_DOCKER_KEY_RE.search(key)
            and val
            and not _DOCKER_PLACEHOLDER_RE.match(val)
        )
    return False


def scan_dockerfile_with_rulepack(
    relative_path: str, content: bytes, rulepack: RulepackManifest
) -> list[ProjectSignal]:
    """Static security checks over Dockerfile instructions without executing builds."""
    if not content or b"\x00" in content:
        return []
    docker_rules = rulepack.enabled_rules(kind="dockerfile_rule")
    if not docker_rules:
        return []
    by_check = {rule.check: rule for rule in docker_rules}
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return []

    source_sha = hashlib.sha256(content).hexdigest()
    instructions = _dockerfile_logical_instructions(text)
    signals: list[ProjectSignal] = []

    stage_aliases: set[str] = set()
    current_stage_from_line: int | None = None
    current_stage_user_is_non_root = False
    current_stage_flagged_root = False

    for start_line, end_line, keyword, args in instructions:
        if keyword == "FROM":
            current_stage_from_line = start_line
            current_stage_user_is_non_root = False
            current_stage_flagged_root = False
            # Strip flags like --platform=linux/amd64
            tokens = [tok for tok in args.split() if not tok.startswith("--")]
            if not tokens:
                continue
            image = tokens[0]
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_aliases.add(tokens[2].lower())
            if "docker_unpinned_from" in by_check:
                lower_img = image.lower()
                if lower_img != "scratch" and lower_img not in stage_aliases:
                    has_digest = "@sha256:" in lower_img
                    after_slash = lower_img.rsplit("/", 1)[-1]
                    has_tag = ":" in after_slash
                    is_latest = after_slash.endswith(":latest")
                    if not has_digest and (not has_tag or is_latest):
                        signals.append(
                            _signal_from_rule(
                                rule=by_check["docker_unpinned_from"],
                                pack_sha256=rulepack.pack_sha256,
                                relative_path=relative_path,
                                source_sha256=source_sha,
                                line=start_line,
                                column=1,
                                end_line=end_line,
                                end_column=max(2, len(args) + 6),
                                call="dockerfile:FROM",
                            )
                        )

        elif keyword == "USER":
            principal = args.split(":", 1)[0].strip().lower()
            if principal in {"root", "0"}:
                current_stage_user_is_non_root = False
                if "docker_root_user" in by_check:
                    current_stage_flagged_root = True
                    signals.append(
                        _signal_from_rule(
                            rule=by_check["docker_root_user"],
                            pack_sha256=rulepack.pack_sha256,
                            relative_path=relative_path,
                            source_sha256=source_sha,
                            line=start_line,
                            column=1,
                            end_line=end_line,
                            end_column=max(2, len(args) + 6),
                            call="dockerfile:USER",
                        )
                    )
            elif principal:
                current_stage_user_is_non_root = True

        elif keyword == "RUN" and "docker_pipe_to_shell" in by_check:
            if _PIPE_TO_SHELL_RE.search(args):
                signals.append(
                    _signal_from_rule(
                        rule=by_check["docker_pipe_to_shell"],
                        pack_sha256=rulepack.pack_sha256,
                        relative_path=relative_path,
                        source_sha256=source_sha,
                        line=start_line,
                        column=1,
                        end_line=end_line,
                        end_column=max(2, min(len(args) + 5, 120)),
                        call="dockerfile:RUN",
                    )
                )

        elif (
            keyword in {"ENV", "ARG"}
            and "docker_secret_env_arg" in by_check
            and _has_sensitive_assignment(keyword, args)
        ):
            signals.append(
                _signal_from_rule(
                    rule=by_check["docker_secret_env_arg"],
                    pack_sha256=rulepack.pack_sha256,
                    relative_path=relative_path,
                    source_sha256=source_sha,
                    line=start_line,
                    column=1,
                    end_line=end_line,
                    end_column=max(2, len(keyword) + 2),
                    call=f"dockerfile:{keyword}[REDACTED]",
                )
            )

    if (
        "docker_root_user" in by_check
        and current_stage_from_line is not None
        and not current_stage_user_is_non_root
        and not current_stage_flagged_root
    ):
        signals.append(
            _signal_from_rule(
                rule=by_check["docker_root_user"],
                pack_sha256=rulepack.pack_sha256,
                relative_path=relative_path,
                source_sha256=source_sha,
                line=current_stage_from_line,
                column=1,
                end_line=current_stage_from_line,
                end_column=5,
                call="dockerfile:MISSING_USER",
            )
        )

    signals.sort(key=lambda s: (s.line, s.column, s.rule_id))
    return signals
