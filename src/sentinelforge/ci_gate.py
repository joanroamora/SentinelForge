"""Deterministic, strictly non-interactive CI/CD policy evaluation over project scans.

Never waits for stdin or interactive input. Evaluates explicit policy thresholds
(`fail | warn | pass` and severity floors) and emits predictable exit codes:
  0 = PASS (or non-blocking WARN)
  1 = FAIL (security policy threshold breached)
  2 = ERROR (technical or intake failure)
  3 = PARTIAL (incomplete scan under `--strict-partial` without policy failure)
"""

from __future__ import annotations

from collections import Counter
from typing import Literal

from pydantic import Field

from .contracts import Contract
from .project_scan import ProjectScanReport

EXIT_OK = 0
EXIT_POLICY_FAILED = 1
EXIT_TECHNICAL_ERROR = 2
EXIT_PARTIAL = 3

CiPolicyMode = Literal["fail", "warn", "pass"]
CiSeverityThreshold = Literal["critical", "high", "warning", "info", "none"]
CiVerdict = Literal["PASS", "WARN", "FAIL", "PARTIAL", "ERROR"]

_SEVERITY_RANK: dict[str, int] = {
    "info": 1,
    "warning": 2,
    "high": 3,
    "critical": 4,
    "none": 99,
}


class CiPolicyResult(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["ci_policy_result"] = "ci_policy_result"
    non_interactive: Literal[True] = True
    policy: CiPolicyMode
    fail_on: CiSeverityThreshold
    strict_partial: bool = False
    verdict: CiVerdict
    exit_code: Literal[0, 1, 2, 3]
    reason: str
    analysis_id: str | None = None
    project_label: str
    input_kind: Literal["directory", "zip"]
    scan_status: Literal["COMPLETED", "PARTIAL", "ERROR"]
    rulepack: str
    advisory_pack: str
    files_scanned: int = Field(ge=0, strict=True)
    code_signals_total: int = Field(ge=0, strict=True)
    sca_findings_total: int = Field(ge=0, strict=True)
    findings_at_or_above_threshold: int = Field(ge=0, strict=True)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    sarif_output: str | None = None
    pending_review: bool = False
    limitations: list[str] = Field(default_factory=list)


def evaluate_ci_policy(
    report: ProjectScanReport,
    *,
    policy: CiPolicyMode = "fail",
    fail_on: CiSeverityThreshold = "high",
    strict_partial: bool = False,
    analysis_id: str | None = None,
    sarif_output: str | None = None,
) -> CiPolicyResult:
    """Evaluate a ProjectScanReport against explicit CI/CD policy rules without blocking."""
    severities: list[str] = [
        sig.severity for file_item in report.files for sig in file_item.signals
    ]
    severities.extend(dep.severity for dep in report.dependency_findings)
    counts = dict(sorted(Counter(severities).items()))
    threshold_rank = _SEVERITY_RANK[fail_on]
    breaching = sum(1 for sev in severities if _SEVERITY_RANK.get(sev, 0) >= threshold_rank)
    has_incomplete = report.files_with_errors > 0 or any(
        sk.reason not in {"ignored_directory", "hidden_skipped"} for sk in report.skipped
    )
    pending_review = (report.total_signals + report.total_dependency_findings) > 0

    if report.status == "ERROR":
        verdict: CiVerdict = "ERROR"
        exit_code: Literal[0, 1, 2, 3] = EXIT_TECHNICAL_ERROR
        reason = "scan_technical_error"
    elif breaching > 0 and policy == "fail":
        verdict = "FAIL"
        exit_code = EXIT_POLICY_FAILED
        reason = f"policy_threshold_breached:{fail_on}:{breaching}"
    elif strict_partial and has_incomplete:
        verdict = "PARTIAL"
        exit_code = EXIT_PARTIAL
        reason = "scan_incomplete_under_strict_partial"
    elif breaching > 0 and policy == "warn":
        verdict = "WARN"
        exit_code = EXIT_OK
        reason = f"policy_warn_non_blocking:{fail_on}:{breaching}"
    elif pending_review and policy == "warn":
        verdict = "WARN"
        exit_code = EXIT_OK
        reason = "findings_below_threshold_non_blocking"
    else:
        verdict = "PASS"
        exit_code = EXIT_OK
        reason = (
            "no_blocking_findings"
            if pending_review
            else "no_matches_in_active_rulepack_and_advisories"
        )

    return CiPolicyResult(
        policy=policy,
        fail_on=fail_on,
        strict_partial=strict_partial,
        verdict=verdict,
        exit_code=exit_code,
        reason=reason,
        analysis_id=analysis_id,
        project_label=report.project_label,
        input_kind=report.input_kind,
        scan_status=report.status,
        rulepack=f"{report.rulepack_id}@{report.rulepack_version}",
        advisory_pack=f"{report.advisory_pack_id}@{report.advisory_pack_version}",
        files_scanned=report.files_scanned,
        code_signals_total=report.total_signals,
        sca_findings_total=report.total_dependency_findings,
        findings_at_or_above_threshold=breaching,
        counts_by_severity=counts,
        sarif_output=sarif_output,
        pending_review=pending_review,
        limitations=report.limitations,
    )
