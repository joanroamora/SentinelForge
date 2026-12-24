"""One local investigation per signal, with independent static verification."""

from typing import Literal, Self

from pydantic import Field, model_validator

from .argument_lineage import ArgumentInvestigation, investigate_argument
from .contracts import Contract
from .local_scan import LocalScanReport
from .source_review import SourceReview, review_original_source


class FindingResult(Contract):
    review: SourceReview
    investigation: ArgumentInvestigation | None = None

    @model_validator(mode="after")
    def single_reviewed_signal(self) -> Self:
        if len(self.review.decisions) != 1:
            raise ValueError("finding_requires_one_decision")
        decision = self.review.decisions[0]
        if (decision.result == "pattern_reproduced") != (self.investigation is not None):
            raise ValueError("finding_investigation_requires_reproduced_pattern")
        if self.investigation is not None and (
            self.investigation.source_sha256 != self.review.source_sha256
            or len(self.investigation.traces) != 1
            or self.investigation.traces[0].hypothesis.signal_fingerprint != decision.signal_fingerprint
        ):
            raise ValueError("finding_investigation_reference_mismatch")
        return self


class FindingTask(Contract):
    signal_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    line: int = Field(ge=1)
    column: int = Field(ge=1)
    stage: Literal["pending", "source_review", "argument_trace"]
    outcome: Literal["steps_reproduced", "inconclusive", "not_reproduced"] | None = None


class CoordinatorState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["finding_coordination"] = "finding_coordination"
    analysis_id: str
    revision: int = Field(ge=1)
    scan_status: Literal["COMPLETED", "ERROR"]
    tasks: list[FindingTask] = Field(max_length=100)
    # Only failures from this invocation. A failed task stays pending in the case.
    errors: dict[str, str] = Field(default_factory=dict)


def investigate_finding(report: LocalScanReport, content: bytes, fingerprint: str,
                        existing_review: SourceReview | None) -> FindingResult:
    if existing_review is None:
        review = review_original_source(report, content, signal_fingerprint=fingerprint)
    else:
        decision = next(d for d in existing_review.decisions if d.signal_fingerprint == fingerprint)
        review = existing_review.model_copy(update={"decisions": [decision]})
    investigation = None
    if review.decisions[0].result == "pattern_reproduced":
        investigation = investigate_argument(report, content, review, signal_fingerprint=fingerprint)
    return FindingResult(review=review, investigation=investigation)
