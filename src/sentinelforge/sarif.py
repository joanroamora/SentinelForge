"""OASIS SARIF 2.1.0 exporter for single-file and multi-file SentinelForge reports.

Compatible with GitHub Code Scanning, GitLab SAST, and VS Code SARIF Viewer.
Never embeds raw source snippets or secret values; preserves deterministic
fingerprints, CWE tags, security-severity scores, and explicit limitations.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Literal
from uuid import uuid4

from . import __version__
from .local_scan import LocalScanReport
from .local_source import _RESERVED_NAMES, _checked_root, _is_link
from .project_scan import ProjectScanCase, ProjectScanReport
from .scan_case import ScanCase

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://github.com/joanroamora/SentinelForge"

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "warning": "warning",
    "info": "note",
}
_GITHUB_SECURITY_SEVERITY = {
    "critical": "9.2",
    "high": "7.5",
    "warning": "5.0",
    "info": "2.5",
}


class SarifExportError(ValueError):
    """Stable diagnostic for invalid SARIF output paths or unsupported targets."""

    def __init__(self, code: str, http_status: int = 422) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(code)


def _sarif_level(severity: str) -> Literal["error", "warning", "note"]:
    return _SARIF_LEVEL.get(severity, "warning")  # type: ignore[return-value]


def _security_severity(severity: str) -> str:
    return _GITHUB_SECURITY_SEVERITY.get(severity, "5.0")


def _cwe_tag(cwe: str | None) -> list[str]:
    if not cwe:
        return []
    match = re.fullmatch(r"CWE-([0-9]{1,4})", cwe.strip().upper())
    return [f"external/cwe/cwe-{match.group(1)}"] if match else []


def _rule_entry(
    *,
    rule_id: str,
    short_desc: str,
    full_desc: str,
    help_text: str,
    severity: str,
    tags: list[str],
    help_uri: str | None = None,
) -> dict:
    entry: dict = {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9]", "", rule_id) or "SentinelForgeRule",
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": full_desc},
        "help": {
            "text": help_text,
            "markdown": f"{full_desc}\n\n**Remediation:** {help_text}\n\n_Status: static unverified signal._",
        },
        "defaultConfiguration": {"level": _sarif_level(severity)},
        "properties": {
            "tags": sorted({"security", *tags}),
            "precision": "medium",
            "security-severity": _security_severity(severity),
        },
    }
    if help_uri and help_uri.startswith("https://"):
        entry["helpUri"] = help_uri
    return entry


def _region(line: int, column: int, end_line: int, end_column: int) -> dict:
    safe_end_line = max(line, end_line)
    safe_end_col = max(column + 1, end_column) if safe_end_line == line else max(1, end_column)
    return {
        "startLine": max(1, line),
        "startColumn": max(1, column),
        "endLine": safe_end_line,
        "endColumn": safe_end_col,
    }


def project_report_to_sarif(
    report: ProjectScanReport, *, analysis_id: str | None = None
) -> dict:
    """Convert a consolidated ProjectScanReport (code AST, secrets, Dockerfile, SCA) to SARIF 2.1.0."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []
    notifications: list[dict] = []

    for file_item in report.files:
        for err in file_item.errors:
            notifications.append({
                "descriptor": {"id": f"SF-ERR-{err.code}"},
                "level": "error",
                "message": {"text": f"{file_item.relative_path}: {err.code} — {err.message}"},
            })
        for sig in file_item.signals:
            if sig.rule_id not in rules_by_id:
                tags = [*_cwe_tag(sig.cwe), sig.family.lower(), sig.owasp.lower()]
                rules_by_id[sig.rule_id] = _rule_entry(
                    rule_id=sig.rule_id,
                    short_desc=f"{sig.rule_id} ({sig.cwe})",
                    full_desc=sig.message,
                    help_text=sig.remediation or "Revisa el hallazgo estático y su origen antes de promoverlo.",
                    severity=sig.severity,
                    tags=tags,
                )
            results.append({
                "ruleId": sig.rule_id,
                "level": _sarif_level(sig.severity),
                "message": {"text": f"[{sig.call}] {sig.message}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_item.relative_path},
                        "region": _region(sig.line, sig.column, sig.end_line, sig.end_column),
                    }
                }],
                "partialFingerprints": {"primaryLocationLineHash": sig.fingerprint},
                "properties": {
                    "verification_status": sig.verification_status,
                    "family": sig.family,
                    "cwe": sig.cwe,
                    "owasp": sig.owasp,
                    "severity": sig.severity,
                    "language": file_item.language,
                    "call": sig.call,
                },
            })

    for dep in report.dependency_findings:
        sca_rule_id = f"SCA:{dep.cve_id or dep.advisory_id}"
        if sca_rule_id not in rules_by_id:
            rules_by_id[sca_rule_id] = _rule_entry(
                rule_id=sca_rule_id,
                short_desc=f"{dep.cve_id or dep.advisory_id} in {dep.ecosystem} {dep.package}",
                full_desc=dep.summary,
                help_text=dep.remediation,
                severity=dep.severity,
                tags=["sca", "dependency", dep.ecosystem.lower()],
                help_uri=dep.reference_url,
            )
        fix_note = f" Fixed in: {dep.fixed_version}." if dep.fixed_version else ""
        results.append({
            "ruleId": sca_rule_id,
            "level": _sarif_level(dep.severity),
            "message": {
                "text": (
                    f"{dep.ecosystem} {dep.package}@{dep.evaluated_version} "
                    f"(declared: {dep.declared_spec}, {dep.match_basis}): "
                    f"{dep.summary}{fix_note}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": dep.manifest_path},
                    "region": {"startLine": 1},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": dep.fingerprint},
            "properties": {
                "verification_status": dep.verification_status,
                "ecosystem": dep.ecosystem,
                "package": dep.package,
                "declared_spec": dep.declared_spec,
                "evaluated_version": dep.evaluated_version,
                "match_basis": dep.match_basis,
                "fixed_version": dep.fixed_version,
                "cve_id": dep.cve_id,
                "advisory_id": dep.advisory_id,
                "severity": dep.severity,
            },
        })

    invocation: dict = {
        "executionSuccessful": report.status != "ERROR",
        "properties": {
            "analysis_id": analysis_id,
            "project_label": report.project_label,
            "input_kind": report.input_kind,
            "scan_status": report.status,
            "rulepack": f"{report.rulepack_id}@{report.rulepack_version}",
            "rulepack_sha256": report.rulepack_sha256,
            "advisory_pack": f"{report.advisory_pack_id}@{report.advisory_pack_version}",
            "advisory_pack_sha256": report.advisory_pack_sha256,
            "files_scanned": report.files_scanned,
            "skipped_total": report.skipped_total,
            "limitations": report.limitations,
        },
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SentinelForge",
                    "semanticVersion": __version__,
                    "informationUri": TOOL_INFO_URI,
                    "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                }
            },
            "invocations": [invocation],
            "results": results,
        }],
    }


def project_case_to_sarif(case: ProjectScanCase) -> dict:
    return project_report_to_sarif(case.report, analysis_id=case.id)


def local_report_to_sarif(
    report: LocalScanReport, *, analysis_id: str | None = None
) -> dict:
    """Convert a single-file LocalScanReport (SF-PY-001) to SARIF 2.1.0."""
    rules: list[dict] = []
    results: list[dict] = []
    notifications: list[dict] = []
    uri = report.source.relative_path if report.source else "unknown.py"

    for err in report.errors:
        notifications.append({
            "descriptor": {"id": f"SF-ERR-{err.code}"},
            "level": "error",
            "message": {"text": f"{uri}: {err.code} — {err.message}"},
        })

    if report.signals:
        rules.append(
            _rule_entry(
                rule_id="SF-PY-001",
                short_desc="Subprocess invocation with literal shell=True (CWE-78)",
                full_desc="Uso explícito de shell=True en llamadas reconocidas a subprocess; requiere revisión del origen del comando.",
                help_text="Pasa una lista de argumentos con shell=False y valida cualquier entrada externa.",
                severity="warning",
                tags=["external/cwe/cwe-78", "f1_command_injection", "a03:2021"],
            )
        )

    for sig in report.signals:
        results.append({
            "ruleId": sig.rule_id,
            "level": _sarif_level(sig.severity),
            "message": {"text": f"[{sig.call}] {sig.message}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": _region(sig.line, sig.column, sig.end_line, sig.end_column),
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": sig.fingerprint},
            "properties": {
                "verification_status": sig.verification_status,
                "call": sig.call,
                "severity": sig.severity,
                "source_sha256": sig.source_sha256,
            },
        })

    invocation: dict = {
        "executionSuccessful": report.status != "ERROR",
        "properties": {
            "analysis_id": analysis_id,
            "detector": f"{report.detector}@{report.detector_version}",
            "scan_status": report.status,
            "limitations": report.limitations,
        },
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SentinelForge",
                    "semanticVersion": __version__,
                    "informationUri": TOOL_INFO_URI,
                    "rules": rules,
                }
            },
            "invocations": [invocation],
            "results": results,
        }],
    }


def scan_case_to_sarif(case: ScanCase) -> dict:
    return local_report_to_sarif(case.report, analysis_id=case.id)


def write_sarif_file(root: Path, relative_path: str, sarif_doc: dict) -> str:
    """Atomically write a SARIF JSON report to a validated relative path inside root."""
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
        raise SarifExportError("sarif_output_path_invalid", 422)
    authorized_root, _ = _checked_root(root)
    normalized = relative_path.replace("\\", "/")
    if (
        normalized.startswith("/")
        or PurePosixPath(normalized).is_absolute()
        or PureWindowsPath(relative_path).drive
        or any(ord(ch) < 32 or ch in '<>:"|?*' for ch in normalized)
    ):
        raise SarifExportError("sarif_output_path_invalid", 422)
    parts = tuple(normalized.split("/"))
    if any(
        not part or part in {".", ".."} or part.endswith((".", " "))
        or part.split(".", 1)[0].rstrip(" ").upper() in _RESERVED_NAMES
        for part in parts
    ):
        raise SarifExportError("sarif_output_path_invalid", 422)
    suffix = PurePosixPath(normalized).suffix.lower()
    if suffix not in {".sarif", ".json"}:
        raise SarifExportError("sarif_output_extension_invalid", 422)

    target = authorized_root.joinpath(*parts)
    # Verify no ancestor directory or existing target is a symlink.
    current = authorized_root
    for part in parts[:-1]:
        current = current / part
        if current.exists() and _is_link(current.lstat()):
            raise SarifExportError("sarif_output_unsafe_path", 422)
    if target.exists() and _is_link(target.lstat()):
        raise SarifExportError("sarif_output_unsafe_path", 422)

    target.parent.mkdir(parents=True, exist_ok=True)
    resolved_parent = target.parent.resolve(strict=True)
    if not resolved_parent.is_relative_to(authorized_root):
        raise SarifExportError("sarif_output_unsafe_path", 422)

    payload = (json.dumps(sarif_doc, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    tmp = resolved_parent / f".tmp-{uuid4().hex}"
    try:
        with tmp.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, resolved_parent / target.name)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
    return "/".join(parts)
