"""Persistent real scan contracts; static signals remain unverified observations."""

from datetime import UTC, datetime
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_serializer, model_validator

from .argument_lineage import ArgumentInvestigation, SourceSpan, require_corroboration
from .case_agent import AgentFindingAssessment
from .contracts import Contract, HumanStatement
from .coordination import CoordinatorState, FindingResult, FindingTask
from .investigator import InvestigationError, TraceContext
from .local_scan import LocalScanReport
from .monitor import MonitorAnswerRequest, MonitorConflictError
from .source_review import SourceReview


class ScanContextQuestion(Contract):
    id: str
    signal_fingerprint: str
    prompt: str = (
        "¿De dónde proviene el comando y qué controles limitan sus argumentos? "
        "Describe solo contexto no secreto para la primera señal."
    )
    status: Literal["pending", "answered"] = "pending"


class ScanCase(Contract):
    schema_version: Literal["1.0", "1.1", "1.2", "1.3", "1.4"] = "1.0"
    report_type: Literal["local_scan_case"] = "local_scan_case"
    is_demo: Literal[False] = False
    id: str = Field(pattern=r"^scan-[0-9a-f]{64}$")
    revision: int = Field(ge=1, strict=True)
    created_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    status: Literal["COMPLETED", "PARTIAL", "ERROR"]
    report: LocalScanReport
    question: ScanContextQuestion | None = None
    human_statements: list[HumanStatement] = Field(default_factory=list, max_length=1)
    source_review: SourceReview | None = None
    argument_investigation: ArgumentInvestigation | None = None
    finding_results: dict[str, FindingResult] = Field(default_factory=dict, max_length=100)
    agent_assessments: dict[str, AgentFindingAssessment] = Field(
        default_factory=dict, max_length=100
    )

    @model_serializer(mode="wrap")
    def versioned_payload(self, handler):
        data = handler(self)
        if self.schema_version == "1.0":
            data.pop("source_review", None)
        if self.schema_version in ("1.0", "1.1"):
            data.pop("argument_investigation", None)
        if self.schema_version not in ("1.3", "1.4"):
            data.pop("finding_results", None)
        if self.schema_version != "1.4":
            data.pop("agent_assessments", None)
        return data

    def finding_for_signal(self, signal_fingerprint: str) -> FindingResult:
        index = next(
            (i for i, item in enumerate(self.report.signals) if item.fingerprint == signal_fingerprint),
            None,
        )
        if index is None:
            raise LookupError("scan_signal_not_found")
        saved = self.finding_results.get(signal_fingerprint)
        if saved is not None:
            return saved
        if self.source_review is not None and self.argument_investigation is not None:
            review = self.source_review.model_copy(
                update={"decisions": [self.source_review.decisions[index]]}
            )
            investigation = self.argument_investigation.model_copy(
                update={"traces": [self.argument_investigation.traces[index]]}
            )
            return FindingResult(review=review, investigation=investigation)
        raise InvestigationError("investigator_trace_required")

    @model_validator(mode="after")
    def case_matches_observation(self) -> Self:
        version = (
            "1.4" if self.agent_assessments
            else "1.3" if self.finding_results
            else "1.2" if self.argument_investigation
            else "1.1" if self.source_review
            else "1.0"
        )
        if self.schema_version != version:
            raise ValueError("scan_case_evidence_version_mismatch")
        if self.report.scan_fingerprint is None or self.id != "scan-" + self.report.scan_fingerprint:
            raise ValueError("scan_case_identity_mismatch")
        expected = ("ERROR" if self.report.status == "ERROR" else
                    "PARTIAL" if self.report.signals else "COMPLETED")
        if self.status != expected or bool(self.question) != bool(self.report.signals):
            raise ValueError("scan_case_status_mismatch")
        if self.question is not None:
            if (self.question.id != "question-" + self.id or
                    self.question.signal_fingerprint != self.report.signals[0].fingerprint or
                    (self.question.status == "answered") != bool(self.human_statements)):
                raise ValueError("scan_case_question_mismatch")
            if any(item.question != self.question.prompt for item in self.human_statements):
                raise ValueError("scan_case_statement_mismatch")
        elif self.human_statements:
            raise ValueError("scan_case_has_no_question")
        if self.source_review is not None and (
                self.report.source is None or self.source_review.source_sha256 != self.report.source.sha256
                or [item.signal_fingerprint for item in self.source_review.decisions] !=
                [item.fingerprint for item in self.report.signals]):
            raise ValueError("scan_case_review_reference_mismatch")
        if self.argument_investigation is not None:
            require_corroboration(self.source_review)
            investigation = self.argument_investigation
            if (investigation.source_sha256 != self.report.source.sha256 or
                    [item.hypothesis.signal_fingerprint for item in investigation.traces] !=
                    [item.fingerprint for item in self.report.signals]):
                raise ValueError("scan_case_investigation_reference_mismatch")
            for trace, signal in zip(investigation.traces, self.report.signals, strict=True):
                if not trace.hypothesis.ends_at(signal):
                    raise ValueError("scan_case_investigation_sink_mismatch")
        signals = {signal.fingerprint: signal for signal in self.report.signals}
        for fingerprint, result in self.finding_results.items():
            signal = signals.get(fingerprint)
            if (signal is None or result.review.source_sha256 != signal.source_sha256 or
                    result.review.decisions[0].signal_fingerprint != fingerprint):
                raise ValueError("scan_case_finding_reference_mismatch")
            if result.investigation is not None and not result.investigation.traces[0].hypothesis.ends_at(signal):
                raise ValueError("scan_case_investigation_sink_mismatch")
        for fingerprint, assessment in self.agent_assessments.items():
            signal = signals.get(fingerprint)
            if signal is None or assessment.proposal.signal_fingerprint != fingerprint:
                raise ValueError("scan_case_agent_reference_mismatch")
            try:
                expected_context = TraceContext.from_finding(self.finding_for_signal(fingerprint))
            except (LookupError, InvestigationError):
                raise ValueError("scan_case_agent_context_mismatch") from None
            if assessment.proposal.context != expected_context:
                raise ValueError("scan_case_agent_context_mismatch")
            if assessment.verification is not None:
                obs = assessment.verification.observation
                expected_call = SourceSpan.model_validate(signal, from_attributes=True)
                if obs.source_sha256 != signal.source_sha256 or obs.call != expected_call:
                    raise ValueError("scan_case_agent_verification_mismatch")
        return self

    def coordinator_state(self) -> CoordinatorState:
        tasks = []
        for index, signal in enumerate(self.report.signals):
            decision = self.source_review.decisions[index] if self.source_review else None
            trace = self.argument_investigation.traces[index] if self.argument_investigation else None
            saved = self.finding_results.get(signal.fingerprint)
            if saved is not None:
                decision = saved.review.decisions[0]
                trace = saved.investigation.traces[0] if saved.investigation else None
            task = FindingTask(signal_fingerprint=signal.fingerprint, line=signal.line,
                               column=signal.column, stage="pending")
            if trace:
                task.stage, task.outcome = "argument_trace", trace.verification.result
            elif decision and decision.result != "pattern_reproduced":
                task.stage, task.outcome = "source_review", decision.result
            tasks.append(task)
        return CoordinatorState(analysis_id=self.id, revision=self.revision,
                                scan_status=self.report.status, tasks=tasks)


class ScanAnswerReceipt(Contract):
    schema_version: Literal["1.0"] = "1.0"
    analysis_id: str
    submission_id: UUID
    question_id: str
    revision: int = Field(ge=2)
    statement: HumanStatement


def new_scan_case(report: LocalScanReport) -> ScanCase:
    if report.scan_fingerprint is None:
        raise ValueError(report.errors[0].code if report.errors else "scan_source_missing")
    identity = "scan-" + report.scan_fingerprint
    return ScanCase(
        id=identity, revision=1, report=report,
        status="ERROR" if report.status == "ERROR" else "PARTIAL" if report.signals else "COMPLETED",
        question=(ScanContextQuestion(id="question-" + identity,
                                     signal_fingerprint=report.signals[0].fingerprint)
                  if report.signals else None),
    )


def answer_scan_case(case: ScanCase, request: MonitorAnswerRequest) -> ScanCase:
    if case.question is None:
        raise LookupError("scan_question_not_found")
    if case.human_statements:
        raise MonitorConflictError("monitor_question_already_answered")
    statement = HumanStatement(
        id="statement-" + str(request.submission_id), question=case.question.prompt,
        text=request.text, actor=request.actor, role=request.role,
        effect="Contexto humano recibido sin verificar. No modifica la observación técnica.",
    )
    payload = case.model_dump()
    payload["revision"] += 1
    payload["question"]["status"] = "answered"
    payload["human_statements"] = [statement.model_dump()]
    return ScanCase.model_validate(payload)
