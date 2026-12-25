"""Blindly observe a command argument, then check one explicit structural premise."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, ValidationError, model_validator

from .argument_lineage import SourceSpan
from .contracts import Contract
from .coordination import investigate_finding
from .investigator import ArgumentForm, CheckableProposal, InvestigatorReport, TraceContext
from .local_scan import LocalScanSignal, scan_source_bytes


class VerificationError(ValueError):
    """Invalid input, identity conflict or technical failure. Never a security verdict."""


class SourceObservation(Contract):
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    call: SourceSpan
    location: SourceSpan
    form: ArgumentForm


Comparison = Literal["supported", "contradicted", "inconclusive"]


def _compare(premise: ArgumentForm, observed: ArgumentForm) -> Comparison:
    if ArgumentForm.unknown in (premise, observed):
        return "inconclusive"
    return "supported" if premise == observed else "contradicted"


class VerificationReport(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["premise_verification"] = "premise_verification"
    scope: Literal["argument_syntax_only"] = "argument_syntax_only"
    signal_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    proposal_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    premise_source: Literal["proposal", "explicit_check", "unspecified"]
    premise: ArgumentForm
    observation: SourceObservation
    result: Comparison
    trace_result: Literal["inconclusive"] = "inconclusive"
    risk_status: Literal["unverified"] = "unverified"

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.result != _compare(self.premise, self.observation.form)
                or (self.premise_source == "unspecified" and self.premise != ArgumentForm.unknown)):
            raise ValueError("verification_inconsistent_result")
        return self


def _observe(content: bytes, signal: LocalScanSignal) -> SourceObservation:
    location = SourceSpan.model_validate(signal, from_attributes=True)
    command = [sys.executable, "-I", "-S", str(Path(__file__).with_name("_premise_worker.py")),
               location.model_dump_json()]
    try:
        process = subprocess.run(command, input=content, capture_output=True, timeout=5, check=False)
    except subprocess.TimeoutExpired:
        raise VerificationError("verification_worker_timeout") from None
    except OSError:
        raise VerificationError("verification_worker_unavailable") from None
    if process.returncode or len(process.stdout) > 2048:
        raise VerificationError("verification_worker_failed")
    try:
        evidence = SourceObservation.model_validate_json(process.stdout)
    except ValidationError:
        raise VerificationError("verification_invalid_observation") from None
    if evidence.source_sha256 != signal.source_sha256 or evidence.call != location:
        raise VerificationError("verification_observation_mismatch")
    return evidence


class VerificationAgent:
    def verify(self, proposal: InvestigatorReport, label: str, content: bytes, *,
               check: ArgumentForm | None = None) -> VerificationReport:
        try:
            proposal = InvestigatorReport.model_validate(proposal.model_dump())
        except ValidationError:
            raise VerificationError("verification_invalid_proposal") from None
        output = proposal.run.output
        if isinstance(output, CheckableProposal):
            if check is not None:
                raise VerificationError("verification_premise_override")
            premise, origin = output.premise, "proposal"
        else:
            premise = check or ArgumentForm.unknown
            origin = "explicit_check" if check is not None else "unspecified"

        # Regenerate the signal and trace from original bytes, not the reported context.
        report = scan_source_bytes(label, content)
        if report.status != "COMPLETED":
            raise VerificationError("verification_scan_failed")
        matched = [s for s in report.signals if s.fingerprint == proposal.signal_fingerprint]
        if len(matched) != 1:
            raise VerificationError("verification_signal_mismatch")
        signal = matched[0]
        finding = investigate_finding(report, content, signal.fingerprint, None)
        if TraceContext.from_finding(finding) != proposal.context:
            raise VerificationError("verification_context_mismatch")
        evidence = _observe(content, signal)
        canonical = json.dumps(proposal.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return VerificationReport(
            signal_fingerprint=signal.fingerprint,
            proposal_sha256=hashlib.sha256(canonical.encode("ascii")).hexdigest(),
            premise_source=origin, premise=premise, observation=evidence,
            result=_compare(premise, evidence.form),
        )
