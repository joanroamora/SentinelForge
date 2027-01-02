"""Offline-first Software Composition Analysis (SCA) over manifests and lockfiles.

Extracts declared package versions safely across 8 ecosystems (PyPI, npm, Go, Maven,
NuGet, Packagist, RubyGems, crates.io) without executing build scripts or resolving
external XML entities, then evaluates them against the active OSV advisory pack.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Literal

from pydantic import Field

from .advisory_pack import AdvisoryEntry, AdvisoryPackManifest, OsvEcosystem
from .contracts import Contract
from .rulepack import RuleSeverity

MAX_MANIFEST_PARSE_BYTES = 256 * 1024
MAX_DEPS_PER_MANIFEST = 200
MAX_PROJECT_SCA_FINDINGS = 200

VersionKind = Literal["exact", "lower_bound", "unpinned"]
VersionMatchBasis = Literal["exact_version_match", "range_lower_bound_vulnerable"]

_PY_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,100})(?:\[[^\]]*\])?\s*([^;#\n]*)"
)
_GO_REQ_LINE_RE = re.compile(
    r"^\s*(?:require\s+)?([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+)\s+(v?[0-9][0-9A-Za-z.+-]*)"
)
_GRADLE_DEP_RE = re.compile(
    r"""['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([0-9][0-9A-Za-z._+-]*)['"]"""
)
_GEMFILE_RE = re.compile(
    r"""^\s*gem\s+['"]([A-Za-z0-9._-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?"""
)
_GEMFILE_LOCK_RE = re.compile(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([0-9][0-9A-Za-z._+-]*)\)\s*$")
_XML_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_EXACT_VER_RE = re.compile(r"^(?:===?|==|=)?\s*v?([0-9]+(?:\.[0-9]+){0,3}(?:[-+][A-Za-z0-9._-]+)?)$")
_LOWER_BOUND_RE = re.compile(
    r"^(?:>=|\^|~=|~>|~)\s*v?([0-9]+(?:\.[0-9]+){0,3}(?:[-+][A-Za-z0-9._-]+)?)"
)
_SEMVER_CORE_RE = re.compile(r"^v?([0-9]+(?:\.[0-9]+){0,3})(?:[-.]([A-Za-z0-9._-]+))?")


class DependencySpec(Contract):
    ecosystem: OsvEcosystem
    name: str = Field(min_length=1, max_length=200)
    declared_spec: str = Field(default="", max_length=120)
    version: str | None = Field(default=None, max_length=64)
    version_kind: VersionKind = "unpinned"
    manifest_path: str


class DependencyAdvisoryFinding(Contract):
    """Unverified SCA finding matching a declared dependency against the active advisory pack."""

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    advisory_id: str
    cve_id: str | None = None
    ecosystem: OsvEcosystem
    package: str
    declared_spec: str
    evaluated_version: str
    match_basis: VersionMatchBasis
    fixed_version: str | None = None
    severity: RuleSeverity
    verification_status: Literal["unverified"] = "unverified"
    manifest_path: str
    summary: str
    remediation: str
    reference_url: str | None = None


def normalize_package_name(ecosystem: OsvEcosystem, name: str) -> str:
    cleaned = name.strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    return cleaned.lower()


def parse_version_spec(raw: str) -> tuple[str | None, VersionKind]:
    """Classify a dependency version specifier honestly without inventing versions."""
    cleaned = raw.strip()
    if not cleaned or cleaned in {"*", "latest"} or cleaned.startswith(("$", "{", "git+", "http", "file:", "path:")):
        return None, "unpinned"
    # Take the first clause of a comma/space constraint list (e.g. ">=2.19.0,<3.0").
    first_clause = re.split(r"[,|]", cleaned, maxsplit=1)[0].strip()
    if exact := _EXACT_VER_RE.fullmatch(first_clause):
        return exact.group(1), "exact"
    if lb := _LOWER_BOUND_RE.match(first_clause):
        return lb.group(1), "lower_bound"
    return None, "unpinned"


def _version_tuple(version: str) -> tuple[tuple[int, ...], int, str] | None:
    """Parse version string into comparable (numeric_parts, is_release, prerelease)."""
    cleaned = version.strip().split("+", 1)[0]
    match = _SEMVER_CORE_RE.match(cleaned)
    if not match:
        return None
    nums = tuple(int(part) for part in match.group(1).split("."))
    pre = (match.group(2) or "").lower()
    # Final releases sort strictly after pre-releases of the same numeric tuple.
    is_release = 0 if pre else 1
    return nums, is_release, pre


def compare_versions(left: str, right: str) -> int | None:
    """Compare two version strings deterministically (-1, 0, +1) or None if unparseable."""
    a = _version_tuple(left)
    b = _version_tuple(right)
    if a is None or b is None:
        return None
    a_nums, a_rel, a_pre = a
    b_nums, b_rel, b_pre = b
    max_len = max(len(a_nums), len(b_nums))
    a_pad = a_nums + (0,) * (max_len - len(a_nums))
    b_pad = b_nums + (0,) * (max_len - len(b_nums))
    if a_pad != b_pad:
        return -1 if a_pad < b_pad else 1
    if a_rel != b_rel:
        return -1 if a_rel < b_rel else 1
    if a_pre != b_pre:
        return -1 if a_pre < b_pre else 1
    return 0


def is_version_affected(version: str, advisory: AdvisoryEntry) -> bool:
    """Check whether `version` lies in `[introduced, fixed)` or `[introduced, last_affected]`."""
    if advisory.introduced != "0":
        cmp_intro = compare_versions(version, advisory.introduced)
        if cmp_intro is None or cmp_intro < 0:
            return False
    if advisory.fixed is not None:
        cmp_fixed = compare_versions(version, advisory.fixed)
        return cmp_fixed is not None and cmp_fixed < 0
    if advisory.last_affected is not None:
        cmp_last = compare_versions(version, advisory.last_affected)
        return cmp_last is not None and cmp_last <= 0
    return False


def _add_spec(
    out: list[DependencySpec],
    *,
    ecosystem: OsvEcosystem,
    name: str,
    raw_spec: str,
    manifest_path: str,
    force_exact: bool = False,
) -> None:
    if len(out) >= MAX_DEPS_PER_MANIFEST:
        return
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 200:
        return
    version, kind = parse_version_spec(raw_spec)
    if force_exact and version is not None:
        kind = "exact"
    out.append(
        DependencySpec(
            ecosystem=ecosystem,
            name=clean_name,
            declared_spec=raw_spec.strip()[:120],
            version=version,
            version_kind=kind,
            manifest_path=manifest_path,
        )
    )


def _strip_xml_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_safe_xml(text: str) -> ET.Element | None:
    """Parse bounded XML strictly after rejecting DOCTYPE/ENTITY declarations (anti-XXE)."""
    if _XML_UNSAFE_RE.search(text):
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _parse_pyproject_specs(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    try:
        parsed = tomllib.loads(text)
    except ValueError:
        return out
    project = parsed.get("project")
    if isinstance(project, dict):
        raw_items: list[str] = []
        raw_items.extend(x for x in (project.get("dependencies") or []) if isinstance(x, str))
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for grp in opt.values():
                if isinstance(grp, list):
                    raw_items.extend(x for x in grp if isinstance(x, str))
        for raw in raw_items:
            if match := _PY_REQ_RE.match(raw):
                _add_spec(
                    out,
                    ecosystem="PyPI",
                    name=match.group(1),
                    raw_spec=match.group(2),
                    manifest_path=rel_path,
                )
    return out


def _parse_requirements_specs(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        if match := _PY_REQ_RE.match(stripped):
            _add_spec(
                out,
                ecosystem="PyPI",
                name=match.group(1),
                raw_spec=match.group(2),
                manifest_path=rel_path,
            )
    return out


def _parse_toml_lock_specs(rel_path: str, text: str, ecosystem: OsvEcosystem) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    try:
        parsed = tomllib.loads(text)
    except ValueError:
        return out
    for pkg in parsed.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str) and isinstance(version, str):
            _add_spec(
                out,
                ecosystem=ecosystem,
                name=name,
                raw_spec=version,
                manifest_path=rel_path,
                force_exact=True,
            )
    return out


def _parse_package_json_specs(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    try:
        parsed = json.loads(text)
    except ValueError:
        return out
    if not isinstance(parsed, dict):
        return out
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        block = parsed.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, spec in block.items():
            if isinstance(pkg, str) and isinstance(spec, str):
                _add_spec(
                    out,
                    ecosystem="npm",
                    name=pkg,
                    raw_spec=spec,
                    manifest_path=rel_path,
                )
    return out


def _parse_package_lock_specs(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    try:
        parsed = json.loads(text)
    except ValueError:
        return out
    if not isinstance(parsed, dict):
        return out
    packages = parsed.get("packages")
    if isinstance(packages, dict):
        for key, info in packages.items():
            if not key or not isinstance(info, dict):
                continue
            ver = info.get("version")
            if not isinstance(ver, str):
                continue
            pkg_name = key.split("node_modules/")[-1]
            if pkg_name:
                _add_spec(
                    out,
                    ecosystem="npm",
                    name=pkg_name,
                    raw_spec=ver,
                    manifest_path=rel_path,
                    force_exact=True,
                )
        return out
    deps = parsed.get("dependencies")
    if isinstance(deps, dict):
        for pkg, info in deps.items():
            if isinstance(pkg, str) and isinstance(info, dict) and isinstance(info.get("version"), str):
                _add_spec(
                    out,
                    ecosystem="npm",
                    name=pkg,
                    raw_spec=info["version"],
                    manifest_path=rel_path,
                    force_exact=True,
                )
    return out


def _parse_pom_xml_specs(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    root = _parse_safe_xml(text)
    if root is None:
        return out
    props: dict[str, str] = {}
    for elem in root.iter():
        if _strip_xml_ns(elem.tag) == "properties":
            for child in elem:
                if child.text and child.text.strip():
                    props[_strip_xml_ns(child.tag)] = child.text.strip()
    for elem in root.iter():
        if _strip_xml_ns(elem.tag) != "dependency":
            continue
        group_id = artifact_id = version = ""
        for child in elem:
            tag = _strip_xml_ns(child.tag)
            val = (child.text or "").strip()
            if tag == "groupId":
                group_id = val
            elif tag == "artifactId":
                artifact_id = val
            elif tag == "version":
                version = val
        if version.startswith("${") and version.endswith("}"):
            version = props.get(version[2:-1], version)
        if group_id and artifact_id:
            _add_spec(
                out,
                ecosystem="Maven",
                name=f"{group_id}:{artifact_id}",
                raw_spec=version,
                manifest_path=rel_path,
                force_exact=bool(version and not version.startswith("${")),
            )
    return out


def _parse_csproj_or_packages_config(rel_path: str, text: str) -> list[DependencySpec]:
    out: list[DependencySpec] = []
    root = _parse_safe_xml(text)
    if root is None:
        return out
    for elem in root.iter():
        tag = _strip_xml_ns(elem.tag)
        if tag == "PackageReference":
            pkg = elem.attrib.get("Include") or elem.attrib.get("Update") or ""
            ver = elem.attrib.get("Version") or ""
            if not ver:
                for child in elem:
                    if _strip_xml_ns(child.tag) == "Version" and child.text:
                        ver = child.text.strip()
            if pkg:
                _add_spec(out, ecosystem="NuGet", name=pkg, raw_spec=ver, manifest_path=rel_path)
        elif tag == "package":
            pkg = elem.attrib.get("id") or ""
            ver = elem.attrib.get("version") or ""
            if pkg:
                _add_spec(
                    out,
                    ecosystem="NuGet",
                    name=pkg,
                    raw_spec=ver,
                    manifest_path=rel_path,
                    force_exact=True,
                )
    return out


def extract_dependency_specs(relative_path: str, content: bytes) -> list[DependencySpec]:
    """Extract bounded dependency coordinates (ecosystem, name, version) safely from a manifest."""
    if not content or len(content) > MAX_MANIFEST_PARSE_BYTES or b"\x00" in content:
        return []
    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        return []
    name = PurePosixPath(relative_path).name.lower()
    out: list[DependencySpec] = []

    if name == "pyproject.toml":
        out = _parse_pyproject_specs(relative_path, text)
    elif re.fullmatch(r"requirements(?:[-_][a-z0-9._-]+)?\.txt", name):
        out = _parse_requirements_specs(relative_path, text)
    elif name in {"poetry.lock", "uv.lock"}:
        out = _parse_toml_lock_specs(relative_path, text, "PyPI")
    elif name == "package.json":
        out = _parse_package_json_specs(relative_path, text)
    elif name == "package-lock.json":
        out = _parse_package_lock_specs(relative_path, text)
    elif name == "go.mod":
        for line in text.splitlines():
            if match := _GO_REQ_LINE_RE.match(line):
                _add_spec(
                    out,
                    ecosystem="Go",
                    name=match.group(1),
                    raw_spec=match.group(2),
                    manifest_path=relative_path,
                    force_exact=True,
                )
    elif name == "pom.xml":
        out = _parse_pom_xml_specs(relative_path, text)
    elif name in {"build.gradle", "build.gradle.kts"}:
        for match in _GRADLE_DEP_RE.finditer(text):
            _add_spec(
                out,
                ecosystem="Maven",
                name=match.group(1),
                raw_spec=match.group(2),
                manifest_path=relative_path,
                force_exact=True,
            )
    elif name.endswith(".csproj") or name == "packages.config":
        out = _parse_csproj_or_packages_config(relative_path, text)
    elif name == "composer.json":
        try:
            parsed = json.loads(text)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            for section in ("require", "require-dev"):
                block = parsed.get(section)
                if not isinstance(block, dict):
                    continue
                for pkg, spec in block.items():
                    if (
                        isinstance(pkg, str)
                        and isinstance(spec, str)
                        and "/" in pkg
                    ):
                        _add_spec(
                            out,
                            ecosystem="Packagist",
                            name=pkg,
                            raw_spec=spec,
                            manifest_path=relative_path,
                        )
    elif name == "composer.lock":
        try:
            parsed = json.loads(text)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            for section in ("packages", "packages-dev"):
                for item in parsed.get(section) or []:
                    if (
                        isinstance(item, dict)
                        and isinstance(item.get("name"), str)
                        and isinstance(item.get("version"), str)
                    ):
                        _add_spec(
                            out,
                            ecosystem="Packagist",
                            name=item["name"],
                            raw_spec=item["version"],
                            manifest_path=relative_path,
                            force_exact=True,
                        )
    elif name == "gemfile":
        for line in text.splitlines():
            if match := _GEMFILE_RE.match(line):
                _add_spec(
                    out,
                    ecosystem="RubyGems",
                    name=match.group(1),
                    raw_spec=match.group(2) or "",
                    manifest_path=relative_path,
                )
    elif name == "gemfile.lock":
        in_specs = False
        for line in text.splitlines():
            if line.strip() == "specs:":
                in_specs = True
                continue
            if in_specs and line and not line.startswith(" "):
                in_specs = False
            if in_specs and (match := _GEMFILE_LOCK_RE.match(line)):
                _add_spec(
                    out,
                    ecosystem="RubyGems",
                    name=match.group(1),
                    raw_spec=match.group(2),
                    manifest_path=relative_path,
                    force_exact=True,
                )
    elif name == "cargo.toml":
        try:
            parsed = tomllib.loads(text)
        except ValueError:
            return []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            block = parsed.get(section)
            if not isinstance(block, dict):
                continue
            for pkg, val in block.items():
                if not isinstance(pkg, str):
                    continue
                raw_spec = (
                    val
                    if isinstance(val, str)
                    else val.get("version", "") if isinstance(val, dict) and isinstance(val.get("version"), str) else ""
                )
                _add_spec(
                    out,
                    ecosystem="crates.io",
                    name=pkg,
                    raw_spec=raw_spec,
                    manifest_path=relative_path,
                )
    elif name == "cargo.lock":
        out = _parse_toml_lock_specs(relative_path, text, "crates.io")

    # Deduplicate while preserving deterministic ordering.
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[DependencySpec] = []
    for spec in out:
        key = (spec.ecosystem, normalize_package_name(spec.ecosystem, spec.name), spec.version or "", spec.manifest_path)
        if key not in seen:
            seen.add(key)
            unique.append(spec)
    return unique


def _fingerprint(parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()


def evaluate_dependencies(
    specs: list[DependencySpec], advisory_pack: AdvisoryPackManifest
) -> tuple[list[DependencyAdvisoryFinding], int, int]:
    """Match extracted DependencySpecs against the active OSV advisory pack.

    Returns (findings, evaluated_versioned_count, unversioned_count).
    Never invents alerts for unversioned dependencies.
    """
    index: dict[tuple[OsvEcosystem, str], list[AdvisoryEntry]] = {}
    for entry in advisory_pack.advisories:
        key = (entry.ecosystem, normalize_package_name(entry.ecosystem, entry.package))
        index.setdefault(key, []).append(entry)

    findings: list[DependencyAdvisoryFinding] = []
    seen_fps: set[str] = set()
    evaluated = 0
    unversioned = 0

    for spec in specs:
        if spec.version is None or spec.version_kind == "unpinned":
            unversioned += 1
            continue
        evaluated += 1
        key = (spec.ecosystem, normalize_package_name(spec.ecosystem, spec.name))
        candidates = index.get(key)
        if not candidates:
            continue
        basis: VersionMatchBasis = (
            "exact_version_match"
            if spec.version_kind == "exact"
            else "range_lower_bound_vulnerable"
        )
        for adv in candidates:
            if not is_version_affected(spec.version, adv):
                continue
            fp = _fingerprint([
                advisory_pack.pack_sha256,
                adv.id,
                spec.ecosystem,
                normalize_package_name(spec.ecosystem, spec.name),
                spec.version,
                spec.manifest_path,
            ])
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            findings.append(
                DependencyAdvisoryFinding(
                    fingerprint=fp,
                    advisory_id=adv.id,
                    cve_id=adv.cve,
                    ecosystem=spec.ecosystem,
                    package=spec.name,
                    declared_spec=spec.declared_spec or spec.version,
                    evaluated_version=spec.version,
                    match_basis=basis,
                    fixed_version=adv.fixed,
                    severity=adv.severity,
                    manifest_path=spec.manifest_path,
                    summary=adv.summary,
                    remediation=adv.remediation,
                    reference_url=adv.reference_url,
                )
            )
            if len(findings) >= MAX_PROJECT_SCA_FINDINGS:
                break
        if len(findings) >= MAX_PROJECT_SCA_FINDINGS:
            break

    sev_rank = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    findings.sort(
        key=lambda f: (sev_rank.get(f.severity, 9), f.manifest_path, f.package.lower(), f.advisory_id)
    )
    return findings, evaluated, unversioned
