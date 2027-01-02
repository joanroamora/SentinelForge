"""Bounded multi-file project scanning over local directories and untrusted ZIP archives.

Never extracts archives to disk, never follows symlinks, never reads hidden/.env files,
and never imports or executes scanned code. Uses the active declarative Rulepack and
AnalyzerRegistry to run Python AST families (F1-F5), cross-language redacted secret
detection across all 10 target languages, and Dockerfile static checks.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import platform
import stat
import time
import zipfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from .contracts import Contract
from .detectors import (
    ProjectSignal,
    scan_dockerfile_with_rulepack,
    scan_secrets_with_rulepack,
)
from .languages import (
    ALL_IGNORED_DIRS,
    LANGUAGES_BY_ID,
    AnalyzerRegistry,
    LanguageAnalyzer,
    LanguageId,
    LanguageSummary,
    PackageManifestInfo,
    ProjectTopology,
    build_registry_for_rulepack,
    detect_language,
    detect_manifest,
    extract_manifest_dependencies,
)
from .local_scan import (
    DETECTOR_VERSION,
    LocalScanError,
)
from .local_source import (
    _RESERVED_NAMES,
    MAX_SOURCE_BYTES,
    LocalSourceError,
    _checked_root,
    _is_link,
    _load_local_data,
    _signature,
)
from .rulepack import RulepackManifest, load_active_rulepack

MAX_ZIP_BYTES = 2 * 1024 * 1024
MAX_PROJECT_BYTES = 2 * 1024 * 1024
MAX_DECLARED_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_PROJECT_FILES = 100
MAX_ARCHIVE_ENTRIES = 1000
MAX_DIRECTORY_DEPTH = 12
MAX_SKIPPED_LIST = 200
MAX_MANIFESTS = 100
MAX_PROJECT_SCAN_SECONDS = 45.0
MAX_COMPRESSION_RATIO = 100

IGNORED_DIRS = ALL_IGNORED_DIRS

SkipReason = Literal[
    "ignored_directory",
    "hidden_skipped",
    "symlink_skipped",
    "non_regular_file",
    "file_too_large",
    "file_limit_exceeded",
    "project_size_limit",
    "depth_limit_exceeded",
    "invalid_path",
    "read_error",
    "scan_timeout_budget",
]

_INCOMPLETE_SKIP_REASONS = frozenset({
    "symlink_skipped",
    "non_regular_file",
    "file_too_large",
    "file_limit_exceeded",
    "project_size_limit",
    "depth_limit_exceeded",
    "invalid_path",
    "read_error",
    "scan_timeout_budget",
})

PROJECT_LIMITATIONS = (
    "Inspecciona hasta 100 archivos elegibles (10 lenguajes y Dockerfile) de hasta 64 KiB cada uno (máximo 2 MiB en total).",
    "Evalúa reglas AST locales en los 10 lenguajes objetivo (Python AST + Tree-sitter aislado) y secretos redactados transversales.",
    "Dockerfile evalúa reglas estáticas de imagen base, usuario root, descarga a shell y secretos literales en ENV/ARG.",
    "Los secretos detectados se redactan estrictamente: nunca se guarda ni se muestra el valor del secreto en informes o SQLite.",
    "No realiza flujo de datos entre archivos ni consulta bases CVE externas para las dependencias listadas.",
    "Omite directorios ocultos (como .git, .venv, .env) y dependencias/compilados (node_modules, target, vendor, bin, obj).",
    "No extrae archivos ZIP a disco, no sigue enlaces simbólicos y nunca importa ni ejecuta código del proyecto.",
    "Cero señales significa sin coincidencias en las reglas activas del rulepack sobre los archivos revisados, no que el proyecto sea seguro.",
)


class ProjectScanError(ValueError):
    """Stable intake/archive error without leaking host paths or internal tracebacks."""

    def __init__(self, code: str, http_status: int = 422) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(code)


class ProjectFileResult(Contract):
    relative_path: str
    language: LanguageId | Literal["dockerfile"] = "python"
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0, le=MAX_SOURCE_BYTES, strict=True)
    status: Literal["COMPLETED", "ERROR"]
    signals: list[ProjectSignal] = Field(default_factory=list)
    errors: list[LocalScanError] = Field(default_factory=list)


class ProjectSkippedEntry(Contract):
    relative_path: str
    reason: SkipReason


class ProjectScanReport(Contract):
    schema_version: Literal["1.0", "1.1"] = "1.1"
    report_type: Literal["local_project_scan"] = "local_project_scan"
    is_demo: Literal[False] = False
    input_kind: Literal["directory", "zip"]
    project_label: str
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    scan_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    detector: str = "sentinelforge-rulepack-engine"
    detector_version: str = DETECTOR_VERSION
    python_version: str = Field(default_factory=platform.python_version)
    rulepack_id: str = "sentinelforge-core"
    rulepack_version: str = "1.0.0"
    rulepack_sha256: str = Field(default="", pattern=r"^(?:|[0-9a-f]{64})$")
    rules: list[str] = Field(default_factory=list)
    status: Literal["COMPLETED", "PARTIAL", "ERROR"]
    files_scanned: int = Field(ge=0, strict=True)
    files_with_signals: int = Field(ge=0, strict=True)
    files_with_errors: int = Field(ge=0, strict=True)
    total_signals: int = Field(ge=0, strict=True)
    total_bytes_scanned: int = Field(ge=0, strict=True)
    non_python_files_ignored: int = Field(ge=0, strict=True)
    skipped_total: int = Field(ge=0, strict=True)
    files: list[ProjectFileResult] = Field(default_factory=list, max_length=MAX_PROJECT_FILES)
    skipped: list[ProjectSkippedEntry] = Field(default_factory=list, max_length=MAX_SKIPPED_LIST)
    topology: ProjectTopology = Field(default_factory=ProjectTopology)
    limitations: list[str] = Field(default_factory=lambda: list(PROJECT_LIMITATIONS))

    @model_validator(mode="after")
    def counts_consistent(self) -> Self:
        if (
            self.files_scanned != len(self.files)
            or self.files_with_signals != sum(1 for item in self.files if item.signals)
            or self.files_with_errors != sum(1 for item in self.files if item.status == "ERROR")
            or self.total_signals != sum(len(item.signals) for item in self.files)
            or self.skipped_total < len(self.skipped)
        ):
            raise ValueError("project_scan_counts_mismatch")
        return self


class ProjectScanCase(Contract):
    schema_version: Literal["1.0", "1.1"] = "1.1"
    report_type: Literal["local_project_case"] = "local_project_case"
    is_demo: Literal[False] = False
    id: str = Field(pattern=r"^proj-[0-9a-f]{64}$")
    revision: int = Field(ge=1, strict=True)
    created_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    status: Literal["COMPLETED", "PARTIAL", "ERROR"]
    report: ProjectScanReport

    @model_validator(mode="after")
    def matches_report(self) -> Self:
        if self.id != "proj-" + self.report.scan_fingerprint:
            raise ValueError("project_case_identity_mismatch")
        if self.status != self.report.status:
            raise ValueError("project_case_status_mismatch")
        return self


def new_project_case(report: ProjectScanReport) -> ProjectScanCase:
    return ProjectScanCase(
        id="proj-" + report.scan_fingerprint,
        revision=1,
        status=report.status,
        report=report,
    )


def _fingerprint(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()


def _has_bad_chars(value: str) -> bool:
    return (
        any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value)
        or any(ch in value for ch in '<>:"|?*')
    )


def _is_valid_segment(part: str, *, allow_hidden: bool = False) -> bool:
    if not part or part in {".", ".."}:
        return False
    if not allow_hidden and part.startswith("."):
        return False
    if part.endswith((".", " ")):
        return False
    return part.split(".", 1)[0].rstrip(" ").upper() not in _RESERVED_NAMES


def _is_dockerfile_path(relative_path: str) -> bool:
    name = PurePosixPath(relative_path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.")


def normalize_archive_label(filename: str) -> str:
    """Validate an uploaded ZIP filename without touching the host filesystem."""
    if not isinstance(filename, str) or not filename or len(filename) > 255:
        raise ProjectScanError("archive_label_invalid", 422)
    normalized = filename.replace("\\", "/")
    if (
        "/" in normalized
        or PurePosixPath(normalized).is_absolute()
        or PureWindowsPath(filename).drive
        or _has_bad_chars(normalized)
        or not _is_valid_segment(normalized)
    ):
        raise ProjectScanError("archive_label_invalid", 422)
    if PurePosixPath(normalized).suffix.lower() != ".zip":
        raise ProjectScanError("unsupported_archive_type", 422)
    return normalized


def _resolve_target_directory(root: Path, relative_path: str) -> tuple[str, Path]:
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 1024:
        raise ProjectScanError("project_path_invalid", 422)
    authorized_root, _ = _checked_root(root)
    cleaned = relative_path.replace("\\", "/").strip("/")
    if relative_path in {".", "./", ".\\"} or not cleaned:
        label = authorized_root.name or "project"
        if not _is_valid_segment(label):
            label = "project"
        return label, authorized_root
    if (
        PurePosixPath(relative_path.replace("\\", "/")).is_absolute()
        or PureWindowsPath(relative_path).drive
        or _has_bad_chars(cleaned)
    ):
        raise ProjectScanError("project_path_invalid", 422)
    parts = tuple(cleaned.split("/"))
    if len(parts) > MAX_DIRECTORY_DEPTH or any(not _is_valid_segment(part) for part in parts):
        raise ProjectScanError("project_path_invalid", 422)
    candidate = authorized_root
    try:
        for part in parts:
            candidate = candidate / part
            metadata = candidate.lstat()
            if _is_link(metadata):
                raise ProjectScanError("source_unsafe_path", 422)
            if not stat.S_ISDIR(metadata.st_mode):
                raise ProjectScanError("project_not_directory", 422)
        if not candidate.resolve(strict=True).is_relative_to(authorized_root):
            raise ProjectScanError("source_unsafe_path", 422)
    except FileNotFoundError as error:
        raise ProjectScanError("project_dir_not_found", 404) from error
    except OSError as error:
        raise ProjectScanError("project_read_failed", 422) from error
    return "/".join(parts), candidate


def _read_regular_bounded(path: Path, max_bytes: int) -> bytes:
    before = _signature(path.lstat())
    if before[3] > max_bytes:
        raise LocalSourceError("source_too_large")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        code = "source_unsafe_path" if error.errno == errno.ELOOP else "source_read_failed"
        raise LocalSourceError(code) from error
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or _signature(opened) != before:
            raise LocalSourceError("source_changed")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise LocalSourceError("source_too_large")
        return data
    except OSError as error:
        raise LocalSourceError("source_read_failed") from error
    finally:
        os.close(fd)


class _SkippedCollector:
    def __init__(self) -> None:
        self.entries: list[ProjectSkippedEntry] = []
        self.total = 0
        self.seen_dirs: set[str] = set()
        self.incomplete = False

    def add(self, relative_path: str, reason: SkipReason) -> None:
        if reason in {"ignored_directory", "hidden_skipped"}:
            if relative_path in self.seen_dirs:
                return
            self.seen_dirs.add(relative_path)
        self.total += 1
        if reason in _INCOMPLETE_SKIP_REASONS:
            self.incomplete = True
        if len(self.entries) < MAX_SKIPPED_LIST:
            self.entries.append(ProjectSkippedEntry(relative_path=relative_path, reason=reason))


class _TopologyCollector:
    def __init__(self) -> None:
        self.detected: Counter[LanguageId] = Counter()
        self.analyzed: Counter[LanguageId] = Counter()
        self.manifests: list[PackageManifestInfo] = []
        self.top_level_dirs: set[str] = set()
        self.package_roots: set[str] = set()
        self.max_depth = 0

    def record_parts(self, parts: tuple[str, ...]) -> None:
        self.max_depth = max(self.max_depth, len(parts))
        if len(parts) > 1:
            self.top_level_dirs.add(parts[0])

    def record_language(self, language: LanguageId) -> None:
        self.detected[language] += 1

    def record_analyzed(self, language: LanguageId) -> None:
        self.analyzed[language] += 1

    def record_manifest(self, rel_path: str, content: bytes | None = None) -> None:
        hit = detect_manifest(rel_path)
        if hit is None or len(self.manifests) >= MAX_MANIFESTS:
            return
        ecosystem, kind = hit
        parent = str(PurePosixPath(rel_path).parent)
        self.package_roots.add("." if parent in {"", "."} else parent)
        deps = extract_manifest_dependencies(rel_path, content) if content else []
        self.manifests.append(
            PackageManifestInfo(
                relative_path=rel_path,
                ecosystem=ecosystem,
                kind=kind,
                dependency_count=len(deps),
                dependencies_sample=deps[:60],
            )
        )

    def build(
        self, registry: AnalyzerRegistry, secret_rule_ids: list[str]
    ) -> ProjectTopology:
        summaries: list[LanguageSummary] = []
        ordered = sorted(self.detected.items(), key=lambda pair: (-pair[1], pair[0]))
        for lang_id, count in ordered:
            spec = LANGUAGES_BY_ID[lang_id]
            analyzer = registry.for_language(lang_id)
            if analyzer is not None:
                coverage: Literal["ast_rules_active", "secrets_only", "inventory_only"] = (
                    "ast_rules_active"
                )
                active_rules = list(analyzer.rules)
            elif secret_rule_ids:
                coverage = "secrets_only"
                active_rules = list(secret_rule_ids)
            else:
                coverage = "inventory_only"
                active_rules = []
            summaries.append(
                LanguageSummary(
                    language=lang_id,
                    display_name=spec.display_name,
                    files_detected=count,
                    files_analyzed=self.analyzed[lang_id],
                    coverage=coverage,
                    active_rules=active_rules,
                )
            )
        return ProjectTopology(
            languages=summaries,
            manifests=sorted(self.manifests, key=lambda item: item.relative_path),
            top_level_dirs=sorted(self.top_level_dirs)[:50],
            package_roots=sorted(self.package_roots)[:50],
            max_depth=self.max_depth,
        )


def _resolve_runtime(
    registry: AnalyzerRegistry | None,
    rulepack: RulepackManifest | None,
) -> tuple[AnalyzerRegistry, RulepackManifest, bool]:
    active_pack = rulepack or load_active_rulepack()
    custom_registry = registry is not None
    active_registry = (
        registry if registry is not None else build_registry_for_rulepack(active_pack)
    )
    return active_registry, active_pack, custom_registry


def _finalize_project_report(
    *,
    input_kind: Literal["directory", "zip"],
    project_label: str,
    artifact_sha256: str,
    files: list[ProjectFileResult],
    skipped: _SkippedCollector,
    topology: ProjectTopology,
    rulepack: RulepackManifest,
    non_python_ignored: int,
    total_bytes: int,
) -> ProjectScanReport:
    files_with_signals = sum(1 for item in files if item.signals)
    files_with_errors = sum(1 for item in files if item.status == "ERROR")
    total_signals = sum(len(item.signals) for item in files)
    if files and files_with_errors == len(files):
        status: Literal["COMPLETED", "PARTIAL", "ERROR"] = "ERROR"
    elif total_signals > 0 or files_with_errors > 0 or skipped.incomplete:
        status = "PARTIAL"
    else:
        status = "COMPLETED"

    enabled_rule_ids = [rule.id for rule in rulepack.enabled_rules()]
    scan_fingerprint = _fingerprint([
        DETECTOR_VERSION,
        platform.python_version(),
        rulepack.pack_id,
        rulepack.pack_version,
        rulepack.pack_sha256,
        input_kind,
        project_label,
        artifact_sha256,
    ])
    return ProjectScanReport(
        input_kind=input_kind,
        project_label=project_label,
        artifact_sha256=artifact_sha256,
        scan_fingerprint=scan_fingerprint,
        rulepack_id=rulepack.pack_id,
        rulepack_version=rulepack.pack_version,
        rulepack_sha256=rulepack.pack_sha256,
        rules=enabled_rule_ids,
        status=status,
        files_scanned=len(files),
        files_with_signals=files_with_signals,
        files_with_errors=files_with_errors,
        total_signals=total_signals,
        total_bytes_scanned=total_bytes,
        non_python_files_ignored=non_python_ignored,
        skipped_total=skipped.total,
        files=files,
        skipped=skipped.entries,
        topology=topology,
    )


def _analyze_candidate(
    *,
    rel_path: str,
    content: bytes,
    language: LanguageId | Literal["dockerfile"],
    analyzer: LanguageAnalyzer | None,
    rulepack: RulepackManifest,
) -> ProjectFileResult:
    digest = hashlib.sha256(content).hexdigest()
    signals: list[ProjectSignal] = []
    errors: list[LocalScanError] = []
    status: Literal["COMPLETED", "ERROR"] = "COMPLETED"

    if language == "dockerfile":
        signals.extend(scan_dockerfile_with_rulepack(rel_path, content, rulepack))
        signals.extend(scan_secrets_with_rulepack(rel_path, content, rulepack))
    elif analyzer is not None:
        outcome = analyzer.analyze(rel_path, content)
        status = outcome.status
        signals.extend(outcome.signals)
        errors.extend(outcome.errors)
        signals.extend(scan_secrets_with_rulepack(rel_path, content, rulepack))
    else:
        signals.extend(scan_secrets_with_rulepack(rel_path, content, rulepack))

    signals.sort(key=lambda item: (item.line, item.column, item.rule_id))
    return ProjectFileResult(
        relative_path=rel_path,
        language=language,
        sha256=digest,
        size_bytes=len(content),
        status=status,
        signals=signals,
        errors=errors,
    )


def scan_local_directory(
    root: Path,
    relative_path: str = ".",
    *,
    registry: AnalyzerRegistry | None = None,
    rulepack: RulepackManifest | None = None,
) -> ProjectScanReport:
    """Walk an authorized local directory safely, map topology, and run active rulepack checks."""
    active_registry, active_pack, _ = _resolve_runtime(registry, rulepack)
    secret_rule_ids = [rule.id for rule in active_pack.enabled_rules(kind="regex_secret")]
    docker_rules_active = bool(active_pack.enabled_rules(kind="dockerfile_rule"))
    label, target = _resolve_target_directory(root, relative_path)
    skipped = _SkippedCollector()
    topology = _TopologyCollector()
    candidates: list[tuple[str, Path, LanguageId | Literal["dockerfile"], LanguageAnalyzer | None]] = []
    out_of_scope = 0
    deadline = time.monotonic() + MAX_PROJECT_SCAN_SECONDS

    def walk(current: Path, prefix: tuple[str, ...]) -> None:
        nonlocal out_of_scope
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            skipped.add("/".join(prefix) or ".", "read_error")
            return
        for entry in entries:
            name = entry.name
            rel_parts = (*prefix, name)
            rel_path = "/".join(rel_parts)
            try:
                meta = os.lstat(entry.path)
            except OSError:
                skipped.add(rel_path, "read_error")
                continue
            if _is_link(meta):
                skipped.add(rel_path, "symlink_skipped")
                continue
            if name.startswith("."):
                skipped.add(rel_path, "hidden_skipped")
                continue
            if stat.S_ISDIR(meta.st_mode):
                if name in IGNORED_DIRS:
                    skipped.add(rel_path, "ignored_directory")
                    continue
                if len(rel_parts) >= MAX_DIRECTORY_DEPTH:
                    skipped.add(rel_path, "depth_limit_exceeded")
                    continue
                if not _is_valid_segment(name) or _has_bad_chars(name):
                    skipped.add(rel_path, "invalid_path")
                    continue
                if len(rel_parts) == 1:
                    topology.top_level_dirs.add(name)
                walk(Path(entry.path), rel_parts)
                continue
            if not stat.S_ISREG(meta.st_mode):
                skipped.add(rel_path, "non_regular_file")
                continue
            topology.record_parts(rel_parts)
            if detect_manifest(rel_path) is not None:
                manifest_bytes = None
                if meta.st_size <= MAX_SOURCE_BYTES:
                    try:
                        manifest_bytes = _read_regular_bounded(Path(entry.path), MAX_SOURCE_BYTES)
                    except LocalSourceError:
                        manifest_bytes = None
                topology.record_manifest(rel_path, manifest_bytes)
            lang = detect_language(rel_path)
            if lang is not None:
                topology.record_language(lang)
            analyzer = None if lang is None else active_registry.for_language(lang)
            is_docker = _is_dockerfile_path(rel_path) and (docker_rules_active or bool(secret_rule_ids))
            eligible_lang: LanguageId | Literal["dockerfile"] | None = (
                "dockerfile"
                if is_docker
                else lang if (analyzer is not None or (lang is not None and secret_rule_ids)) else None
            )
            if eligible_lang is None:
                out_of_scope += 1
                continue
            if not _is_valid_segment(name) or _has_bad_chars(name):
                skipped.add(rel_path, "invalid_path")
                continue
            if meta.st_size > MAX_SOURCE_BYTES:
                skipped.add(rel_path, "file_too_large")
                continue
            candidates.append((rel_path, Path(entry.path), eligible_lang, analyzer))

    walk(target, ())
    files: list[ProjectFileResult] = []
    manifest_rows: list[tuple[str, str]] = []
    total_bytes = 0

    for rel_path, file_path, file_lang, analyzer in candidates:
        if len(files) >= MAX_PROJECT_FILES:
            skipped.add(rel_path, "file_limit_exceeded")
            continue
        if time.monotonic() >= deadline:
            skipped.add(rel_path, "scan_timeout_budget")
            continue
        try:
            content = _read_regular_bounded(file_path, MAX_SOURCE_BYTES)
        except LocalSourceError as error:
            reason: SkipReason = (
                "file_too_large"
                if error.code == "source_too_large"
                else "symlink_skipped" if error.code == "source_unsafe_path" else "read_error"
            )
            skipped.add(rel_path, reason)
            continue
        if total_bytes + len(content) > MAX_PROJECT_BYTES:
            skipped.add(rel_path, "project_size_limit")
            continue
        result = _analyze_candidate(
            rel_path=rel_path,
            content=content,
            language=file_lang,
            analyzer=analyzer,
            rulepack=active_pack,
        )
        if file_lang != "dockerfile":
            topology.record_analyzed(file_lang)
        total_bytes += len(content)
        files.append(result)
        manifest_rows.append((rel_path, result.sha256))

    built_topology = topology.build(active_registry, secret_rule_ids)
    artifact_sha256 = _fingerprint({
        "files": manifest_rows,
        "skipped": [(s.relative_path, s.reason) for s in skipped.entries],
        "skipped_total": skipped.total,
        "non_python": out_of_scope,
        "topology": built_topology.model_dump(mode="json"),
    })
    return _finalize_project_report(
        input_kind="directory",
        project_label=label,
        artifact_sha256=artifact_sha256,
        files=files,
        skipped=skipped,
        topology=built_topology,
        rulepack=active_pack,
        non_python_ignored=out_of_scope,
        total_bytes=total_bytes,
    )


def _validate_zip_entry_name(raw_name: str) -> tuple[tuple[str, ...], bool]:
    if not raw_name or len(raw_name) > 1024:
        raise ProjectScanError("archive_unsafe_path", 422)
    normalized = raw_name.replace("\\", "/")
    is_dir = normalized.endswith("/")
    if (
        normalized.startswith("/")
        or PurePosixPath(normalized).is_absolute()
        or PureWindowsPath(raw_name).drive
        or _has_bad_chars(normalized)
    ):
        raise ProjectScanError("archive_unsafe_path", 422)
    trimmed = normalized[:-1] if is_dir else normalized
    if not trimmed:
        raise ProjectScanError("archive_unsafe_path", 422)
    parts = tuple(trimmed.split("/"))
    if any(not part or part in {".", ".."} for part in parts):
        raise ProjectScanError("archive_unsafe_path", 422)
    if len(parts) > MAX_DIRECTORY_DEPTH:
        raise ProjectScanError("archive_too_deep", 422)
    if any(not _is_valid_segment(part, allow_hidden=True) for part in parts):
        raise ProjectScanError("archive_unsafe_path", 422)
    return parts, is_dir


def _read_zip_member_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    try:
        with archive.open(info, mode="r") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as error:
        raise ProjectScanError("archive_invalid", 422) from error
    if len(raw) > MAX_SOURCE_BYTES:
        raise ProjectScanError("archive_too_large", 413)
    if (
        info.compress_size > 0
        and len(raw) > 16_384
        and len(raw) / info.compress_size > MAX_COMPRESSION_RATIO
    ):
        raise ProjectScanError("archive_suspicious_compression", 422)
    return raw


def scan_zip_bytes(
    label: str,
    archive_bytes: bytes,
    *,
    registry: AnalyzerRegistry | None = None,
    rulepack: RulepackManifest | None = None,
) -> ProjectScanReport:
    """Inspect a bounded ZIP archive strictly in memory with zip-bomb and traversal defenses."""
    active_registry, active_pack, _ = _resolve_runtime(registry, rulepack)
    secret_rule_ids = [rule.id for rule in active_pack.enabled_rules(kind="regex_secret")]
    docker_rules_active = bool(active_pack.enabled_rules(kind="dockerfile_rule"))
    safe_label = normalize_archive_label(label)
    if len(archive_bytes) > MAX_ZIP_BYTES:
        raise ProjectScanError("archive_too_large", 413)
    if not archive_bytes:
        raise ProjectScanError("archive_invalid", 422)
    artifact_sha256 = hashlib.sha256(archive_bytes).hexdigest()

    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes), mode="r")
    except (zipfile.BadZipFile, OSError, ValueError) as error:
        raise ProjectScanError("archive_invalid", 422) from error

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ProjectScanError("archive_too_many_entries", 422)
        total_declared = 0
        seen_paths: set[str] = set()
        candidates: list[
            tuple[str, zipfile.ZipInfo, LanguageId | Literal["dockerfile"], LanguageAnalyzer | None]
        ] = []
        manifest_candidates: list[tuple[str, zipfile.ZipInfo]] = []
        skipped = _SkippedCollector()
        topology = _TopologyCollector()
        out_of_scope = 0

        for info in infos:
            if info.flag_bits & 0x1:
                raise ProjectScanError("archive_encrypted", 422)
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise ProjectScanError("archive_unsafe_path", 422)
            parts, is_dir = _validate_zip_entry_name(info.filename)
            rel_path = "/".join(parts)
            if not is_dir:
                if rel_path in seen_paths:
                    raise ProjectScanError("archive_duplicate_entry", 422)
                seen_paths.add(rel_path)
            if info.file_size < 0:
                raise ProjectScanError("archive_invalid", 422)
            total_declared += info.file_size
            if total_declared > MAX_DECLARED_ARCHIVE_BYTES:
                raise ProjectScanError("archive_too_large", 413)

            if is_dir:
                continue
            ignored_hit = next(
                (i for i, part in enumerate(parts[:-1]) if part in IGNORED_DIRS), None
            )
            if ignored_hit is not None:
                skipped.add("/".join(parts[: ignored_hit + 1]), "ignored_directory")
                continue
            hidden_hit = next((i for i, part in enumerate(parts) if part.startswith(".")), None)
            if hidden_hit is not None:
                skipped.add("/".join(parts[: hidden_hit + 1]), "hidden_skipped")
                continue
            topology.record_parts(parts)
            if detect_manifest(rel_path) is not None:
                manifest_candidates.append((rel_path, info))
            lang = detect_language(rel_path)
            if lang is not None:
                topology.record_language(lang)
            analyzer = None if lang is None else active_registry.for_language(lang)
            is_docker = _is_dockerfile_path(rel_path) and (
                docker_rules_active or bool(secret_rule_ids)
            )
            eligible_lang: LanguageId | Literal["dockerfile"] | None = (
                "dockerfile"
                if is_docker
                else lang if (analyzer is not None or (lang is not None and secret_rule_ids)) else None
            )
            if eligible_lang is None:
                out_of_scope += 1
                continue
            if info.file_size > MAX_SOURCE_BYTES:
                skipped.add(rel_path, "file_too_large")
                continue
            candidates.append((rel_path, info, eligible_lang, analyzer))

        for rel_path, info in sorted(manifest_candidates, key=lambda item: item[0])[:MAX_MANIFESTS]:
            manifest_bytes = (
                _read_zip_member_bounded(archive, info) if info.file_size <= MAX_SOURCE_BYTES else None
            )
            topology.record_manifest(rel_path, manifest_bytes)

        candidates.sort(key=lambda item: item[0])
        files: list[ProjectFileResult] = []
        total_bytes = 0
        deadline = time.monotonic() + MAX_PROJECT_SCAN_SECONDS

        for rel_path, info, file_lang, analyzer in candidates:
            if len(files) >= MAX_PROJECT_FILES:
                skipped.add(rel_path, "file_limit_exceeded")
                continue
            if time.monotonic() >= deadline:
                skipped.add(rel_path, "scan_timeout_budget")
                continue
            raw = _read_zip_member_bounded(archive, info)
            if total_bytes + len(raw) > MAX_PROJECT_BYTES:
                skipped.add(rel_path, "project_size_limit")
                continue
            files.append(
                _analyze_candidate(
                    rel_path=rel_path,
                    content=raw,
                    language=file_lang,
                    analyzer=analyzer,
                    rulepack=active_pack,
                )
            )
            if file_lang != "dockerfile":
                topology.record_analyzed(file_lang)
            total_bytes += len(raw)

    return _finalize_project_report(
        input_kind="zip",
        project_label=safe_label,
        artifact_sha256=artifact_sha256,
        files=files,
        skipped=skipped,
        topology=topology.build(active_registry, secret_rule_ids),
        rulepack=active_pack,
        non_python_ignored=out_of_scope,
        total_bytes=total_bytes,
    )


def scan_local_zip(
    root: Path,
    relative_path: str,
    *,
    rulepack: RulepackManifest | None = None,
) -> ProjectScanReport:
    """Read a bounded local .zip safely and inspect it strictly in memory."""
    try:
        label, content = _load_local_data(
            root, relative_path, suffix=".zip", max_bytes=MAX_ZIP_BYTES
        )
    except LocalSourceError as error:
        status = (
            413 if error.code == "source_too_large"
            else 404 if error.code == "source_not_found" else 422
        )
        raise ProjectScanError(error.code, status) from error
    return scan_zip_bytes(PurePosixPath(label).name, content, rulepack=rulepack)
