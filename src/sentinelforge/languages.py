"""Multi-language architecture registry: 10 target ecosystems, manifests, and directory conventions.

Separates language identification, dependency-manifest recognition, and pluggable AST analyzers
so new language parsers (e.g., Tree-sitter modules) attach without changing persistence or UI.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal, Protocol

from pydantic import Field

from .contracts import Contract
from .detectors import (
    TREESITTER_LANGUAGES,
    ProjectSignal,
    scan_python_with_rulepack,
    scan_treesitter_with_rulepack,
)
from .local_scan import LocalScanError
from .rulepack import RulepackManifest, load_builtin_rulepack

LanguageId = Literal[
    "python",
    "javascript",
    "typescript",
    "java",
    "go",
    "csharp",
    "php",
    "ruby",
    "rust",
    "cpp",
]

ManifestKind = Literal["manifest", "lockfile", "build", "container"]
AnalyzerCoverage = Literal["ast_rules_active", "secrets_only", "inventory_only"]


@dataclass(frozen=True)
class LanguageSpec:
    id: LanguageId
    display_name: str
    extensions: tuple[str, ...]
    manifests: tuple[str, ...]
    lockfiles: tuple[str, ...]
    build_files: tuple[str, ...]
    ignored_dirs: tuple[str, ...]
    layout_hints: tuple[str, ...]


# Top 10 widely adopted market languages with their standard package & directory conventions.
SUPPORTED_LANGUAGES: tuple[LanguageSpec, ...] = (
    LanguageSpec(
        id="python",
        display_name="Python",
        extensions=(".py",),
        manifests=("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "pipfile"),
        lockfiles=("poetry.lock", "uv.lock", "pipfile.lock"),
        build_files=(),
        ignored_dirs=("__pycache__", "venv", "dist", "build"),
        layout_hints=("src", "tests"),
    ),
    LanguageSpec(
        id="javascript",
        display_name="JavaScript",
        extensions=(".js", ".mjs", ".cjs", ".jsx"),
        manifests=("package.json",),
        lockfiles=("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"),
        build_files=(),
        ignored_dirs=("node_modules", "dist", "build"),
        layout_hints=("src", "lib", "test"),
    ),
    LanguageSpec(
        id="typescript",
        display_name="TypeScript",
        extensions=(".ts", ".tsx", ".mts", ".cts"),
        manifests=("tsconfig.json",),
        lockfiles=(),
        build_files=(),
        ignored_dirs=("node_modules", "dist", "build"),
        layout_hints=("src", "types"),
    ),
    LanguageSpec(
        id="java",
        display_name="Java",
        extensions=(".java",),
        manifests=("pom.xml", "build.gradle", "build.gradle.kts"),
        lockfiles=("gradle.lockfile",),
        build_files=("settings.gradle", "settings.gradle.kts"),
        ignored_dirs=("target", "build"),
        layout_hints=("src/main/java", "src/test/java"),
    ),
    LanguageSpec(
        id="go",
        display_name="Go",
        extensions=(".go",),
        manifests=("go.mod", "go.work"),
        lockfiles=("go.sum",),
        build_files=(),
        ignored_dirs=("vendor",),
        layout_hints=("cmd", "internal", "pkg"),
    ),
    LanguageSpec(
        id="csharp",
        display_name="C# / .NET",
        extensions=(".cs",),
        manifests=("directory.packages.props", "packages.config"),
        lockfiles=("packages.lock.json",),
        build_files=("global.json",),
        ignored_dirs=("bin", "obj"),
        layout_hints=("src", "tests"),
    ),
    LanguageSpec(
        id="php",
        display_name="PHP",
        extensions=(".php",),
        manifests=("composer.json",),
        lockfiles=("composer.lock",),
        build_files=(),
        ignored_dirs=("vendor",),
        layout_hints=("src", "app", "tests"),
    ),
    LanguageSpec(
        id="ruby",
        display_name="Ruby",
        extensions=(".rb",),
        manifests=("gemfile",),
        lockfiles=("gemfile.lock",),
        build_files=("rakefile",),
        ignored_dirs=("vendor",),
        layout_hints=("lib", "app", "spec"),
    ),
    LanguageSpec(
        id="rust",
        display_name="Rust",
        extensions=(".rs",),
        manifests=("cargo.toml",),
        lockfiles=("cargo.lock",),
        build_files=(),
        ignored_dirs=("target",),
        layout_hints=("src", "crates", "tests"),
    ),
    LanguageSpec(
        id="cpp",
        display_name="C / C++",
        extensions=(".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh"),
        manifests=("conanfile.txt", "conanfile.py", "vcpkg.json"),
        lockfiles=(),
        build_files=("cmakelists.txt", "makefile", "meson.build"),
        ignored_dirs=("build",),
        layout_hints=("src", "include"),
    ),
)

LANGUAGES_BY_ID: dict[LanguageId, LanguageSpec] = {spec.id: spec for spec in SUPPORTED_LANGUAGES}
EXTENSION_TO_LANGUAGE: dict[str, LanguageId] = {
    ext: spec.id for spec in SUPPORTED_LANGUAGES for ext in spec.extensions
}
ALL_IGNORED_DIRS: frozenset[str] = frozenset(
    {"__MACOSX", *(folder for spec in SUPPORTED_LANGUAGES for folder in spec.ignored_dirs)}
)

_MANIFEST_INDEX: dict[str, tuple[LanguageId, ManifestKind]] = {}
for _spec in SUPPORTED_LANGUAGES:
    for _name in _spec.manifests:
        _MANIFEST_INDEX[_name] = (_spec.id, "manifest")
    for _name in _spec.lockfiles:
        _MANIFEST_INDEX[_name] = (_spec.id, "lockfile")
    for _name in _spec.build_files:
        _MANIFEST_INDEX[_name] = (_spec.id, "build")

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,100})")
_GO_REQ_RE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)\s+v[0-9]")
_MAX_DEP_NAMES = 60


class FileAnalysisResult(Contract):
    language: LanguageId | Literal["dockerfile"]
    status: Literal["COMPLETED", "ERROR"]
    signals: list[ProjectSignal] = Field(default_factory=list)
    errors: list[LocalScanError] = Field(default_factory=list)


class LanguageAnalyzer(Protocol):
    """Common contract for pluggable per-language AST analyzers (stdlib or Tree-sitter)."""

    language_id: LanguageId
    engine_name: str
    rules: tuple[str, ...]

    def analyze(self, relative_path: str, content: bytes) -> FileAnalysisResult: ...


class PythonAstAnalyzer:
    """Active local Python AST analyzer driven by the active declarative rulepack."""

    language_id: LanguageId = "python"
    engine_name: str = "sentinelforge-python-ast"

    def __init__(self, rulepack: RulepackManifest | None = None) -> None:
        self._rulepack = rulepack or load_builtin_rulepack()
        self.rules: tuple[str, ...] = tuple(
            rule.id for rule in self._rulepack.enabled_rules(kind="python_ast")
        )

    def analyze(self, relative_path: str, content: bytes) -> FileAnalysisResult:
        status, signals, errors = scan_python_with_rulepack(
            relative_path, content, self._rulepack
        )
        return FileAnalysisResult(
            language="python",
            status=status,
            signals=signals,
            errors=errors,
        )


class TreeSitterAnalyzer:
    """Isolated Tree-sitter AST analyzer for non-Python languages driven by the active rulepack."""

    def __init__(self, language_id: LanguageId, rulepack: RulepackManifest | None = None) -> None:
        self.language_id: LanguageId = language_id
        self.engine_name: str = f"sentinelforge-treesitter-{language_id}"
        self._rulepack = rulepack or load_builtin_rulepack()
        self.rules: tuple[str, ...] = tuple(
            rule.id
            for rule in self._rulepack.enabled_rules(kind="treesitter_ast")
            if language_id in rule.languages
        )

    def analyze(self, relative_path: str, content: bytes) -> FileAnalysisResult:
        status, signals, errors = scan_treesitter_with_rulepack(
            self.language_id, relative_path, content, self._rulepack
        )
        return FileAnalysisResult(
            language=self.language_id,
            status=status,
            signals=signals,
            errors=errors,
        )


class AnalyzerRegistry:
    """Maps file extensions and language IDs to registered AST analyzers."""

    def __init__(self, analyzers: tuple[LanguageAnalyzer, ...] = ()) -> None:
        self._by_language: dict[LanguageId, LanguageAnalyzer] = {}
        for analyzer in analyzers:
            self._by_language[analyzer.language_id] = analyzer

    def for_language(self, language_id: LanguageId) -> LanguageAnalyzer | None:
        return self._by_language.get(language_id)

    def for_path(self, relative_path: str) -> LanguageAnalyzer | None:
        lang = detect_language(relative_path)
        return None if lang is None else self._by_language.get(lang)

    def active_languages(self) -> tuple[LanguageId, ...]:
        return tuple(self._by_language)


def build_registry_for_rulepack(rulepack: RulepackManifest | None = None) -> AnalyzerRegistry:
    """Build the active AST analyzer registry across all 10 languages for a given rulepack."""
    pack = rulepack or load_builtin_rulepack()
    analyzers: list[LanguageAnalyzer] = []
    if pack.enabled_rules(kind="python_ast"):
        analyzers.append(PythonAstAnalyzer(pack))
    ts_rules = pack.enabled_rules(kind="treesitter_ast")
    for lang_id in TREESITTER_LANGUAGES:
        if any(lang_id in rule.languages for rule in ts_rules):
            analyzers.append(TreeSitterAnalyzer(lang_id, pack))  # type: ignore[arg-type]
    return AnalyzerRegistry(tuple(analyzers))


DEFAULT_ANALYZERS = build_registry_for_rulepack()


class LanguageSummary(Contract):
    language: LanguageId
    display_name: str
    files_detected: int = Field(ge=0, strict=True)
    files_analyzed: int = Field(ge=0, strict=True)
    coverage: AnalyzerCoverage
    active_rules: list[str] = Field(default_factory=list)


class PackageManifestInfo(Contract):
    relative_path: str
    ecosystem: LanguageId | Literal["container"]
    kind: ManifestKind
    dependency_count: int = Field(default=0, ge=0, strict=True)
    dependencies_sample: list[str] = Field(default_factory=list, max_length=_MAX_DEP_NAMES)


class ProjectTopology(Contract):
    """Detected languages, package manifests, and directory organization of a project."""

    supported_languages: int = Field(default=len(SUPPORTED_LANGUAGES), ge=1, strict=True)
    languages: list[LanguageSummary] = Field(default_factory=list)
    manifests: list[PackageManifestInfo] = Field(default_factory=list, max_length=100)
    top_level_dirs: list[str] = Field(default_factory=list, max_length=50)
    package_roots: list[str] = Field(default_factory=list, max_length=50)
    max_depth: int = Field(default=0, ge=0, strict=True)


def detect_language(relative_path: str) -> LanguageId | None:
    suffix = PurePosixPath(relative_path).suffix.lower()
    return EXTENSION_TO_LANGUAGE.get(suffix)


def detect_manifest(relative_path: str) -> tuple[LanguageId | Literal["container"], ManifestKind] | None:
    name = PurePosixPath(relative_path).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "container", "container"
    if name.endswith((".csproj", ".sln")):
        return "csharp", "manifest"
    if name.endswith(".gemspec"):
        return "ruby", "manifest"
    if re.fullmatch(r"requirements(?:[-_][a-z0-9._-]+)?\.txt", name):
        return "python", "manifest"
    return _MANIFEST_INDEX.get(name)


def extract_manifest_dependencies(relative_path: str, content: bytes) -> list[str]:
    """Extract only declared dependency names (never secrets, URLs, or scripts)."""
    name = PurePosixPath(relative_path).name.lower()
    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        return []

    names: list[str] = []
    if name == "pyproject.toml":
        try:
            parsed = tomllib.loads(text)
        except ValueError:
            return []
        project = parsed.get("project")
        if isinstance(project, dict):
            for raw in project.get("dependencies") or []:
                if isinstance(raw, str) and (match := _REQ_NAME_RE.match(raw)):
                    names.append(match.group(1))
            optional = project.get("optional-dependencies")
            if isinstance(optional, dict):
                for group in optional.values():
                    if isinstance(group, list):
                        for raw in group:
                            if isinstance(raw, str) and (match := _REQ_NAME_RE.match(raw)):
                                names.append(match.group(1))
    elif re.fullmatch(r"requirements(?:[-_][a-z0-9._-]+)?\.txt", name):
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            if match := _REQ_NAME_RE.match(stripped):
                names.append(match.group(1))
    elif name == "package.json":
        try:
            parsed = json.loads(text)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                block = parsed.get(section)
                if isinstance(block, dict):
                    names.extend(k for k in block if isinstance(k, str) and len(k) <= 120)
    elif name == "composer.json":
        try:
            parsed = json.loads(text)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            for section in ("require", "require-dev"):
                block = parsed.get(section)
                if isinstance(block, dict):
                    names.extend(k for k in block if isinstance(k, str) and len(k) <= 120)
    elif name == "cargo.toml":
        try:
            parsed = tomllib.loads(text)
        except ValueError:
            return []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            block = parsed.get(section)
            if isinstance(block, dict):
                names.extend(k for k in block if isinstance(k, str) and len(k) <= 120)
    elif name == "go.mod":
        for line in text.splitlines():
            if match := _GO_REQ_RE.match(line):
                names.append(match.group(1))

    deduped = sorted(set(names))
    return deduped
