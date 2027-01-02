"""Application service shared by the CLI and HTTP adapter."""

from pathlib import Path
from uuid import UUID

from .advisory_pack import (
    AdvisoryActionReceipt,
    AdvisoryPackManager,
    AdvisoryPackStatus,
    AdvisoryVerifyReceipt,
)
from .argument_lineage import (
    ArgumentInvestigationReceipt,
    LineageError,
    investigate_argument,
    original_lineage_bytes,
    require_corroboration,
)
from .case_agent import AGENT_PROVIDERS, mock_proposal_for_context
from .ci_gate import (
    CiPolicyMode,
    CiPolicyResult,
    CiSeverityThreshold,
    evaluate_ci_policy,
)
from .contracts import Analysis, AnalysisReport, Evidence, Finding, HumanStatement, ReportRevision
from .coordination import CoordinatorState, investigate_finding
from .demo_fixture import (
    EVIDENCE_DESCRIPTION,
    EVIDENCE_ID,
    FINDING_DESCRIPTION,
    FINDING_ID,
    FINDING_TITLE,
    LIMITATIONS,
    STATEMENT_EFFECT,
    STATEMENT_ID,
    STATEMENT_QUESTION,
    STATEMENT_TEXT,
)
from .evaluation import evaluate_corpus, load_builtin_corpus
from .evaluation_contracts import BuiltinCorpus, EvaluationReport, ExternalEvaluationReceipt
from .external_evaluation import evaluate_local_corpus
from .investigator import FindingInvestigator, TraceContext
from .llm import LLMError, ProviderStatus, configured_harness
from .llm.demo import demo_harness
from .local_scan import LocalScanReport, scan_local_file, scan_source_bytes
from .local_source import load_local_source
from .monitor import MonitorAnswerReceipt, MonitorAnswerRequest, MonitorQuestion
from .project_scan import (
    ProjectScanCase,
    collect_directory_dependency_specs,
    scan_local_directory,
    scan_local_zip,
    scan_zip_bytes,
)
from .repository import ReportConflictError, SQLiteReportRepository
from .rulepack import (
    RulepackActionReceipt,
    RulepackManager,
    RulepackStatus,
    RulepackVerifyReceipt,
)
from .sarif import (
    project_case_to_sarif,
    project_report_to_sarif,
    scan_case_to_sarif,
    write_sarif_file,
)
from .scan_case import ScanAnswerReceipt, ScanCase
from .simulation import DemoFixtureId, SimulationStartRequest, SimulationTrace
from .source_review import (
    SourceReviewError,
    SourceReviewReceipt,
    check_source_identity,
    ensure_original_bytes,
    review_original_source,
)
from .verifier import VerificationAgent, VerificationError
from .workflow import WorkflowCheckpoint


class AnalysisService:
    """Shared application entry point for demo history and bounded static scans."""

    def __init__(
        self,
        database_path: str | Path | None = None,
        *,
        rulepack_dir: str | Path | None = None,
        advisory_dir: str | Path | None = None,
    ) -> None:
        self._repository = SQLiteReportRepository(database_path)
        self._rulepacks = RulepackManager(rulepack_dir)
        self._advisories = AdvisoryPackManager(advisory_dir)

    def get_advisory_status(self) -> AdvisoryPackStatus:
        """Inspect the active offline OSV/CVE advisory pack and rollback availability."""
        return self._advisories.status()

    def verify_advisory_file(
        self, relative_path: str, *, root: Path | None = None
    ) -> AdvisoryVerifyReceipt:
        """Verify schema, SHA-256 integrity, and optional HMAC signature of a local advisory JSON."""
        return self._advisories.verify_file(Path.cwd() if root is None else root, relative_path)

    def install_advisory_file(
        self, relative_path: str, *, root: Path | None = None
    ) -> AdvisoryActionReceipt:
        """Verify, stage, and atomically activate a local declarative OSV advisory JSON pack."""
        return self._advisories.install_file(Path.cwd() if root is None else root, relative_path)

    def rollback_advisories(self) -> AdvisoryActionReceipt:
        """Atomically revert to the previous advisory pack version or built-in snapshot."""
        return self._advisories.rollback()

    def sync_project_advisories(
        self,
        relative_path: str = ".",
        *,
        allow_external: bool = False,
        root: Path | None = None,
        post_json=None,
        get_json=None,
    ) -> AdvisoryActionReceipt:
        """Query OSV.dev only for declared (ecosystem, package, version) tuples when explicitly allowed."""
        specs = collect_directory_dependency_specs(
            Path.cwd() if root is None else root, relative_path
        )
        queries = [
            (spec.ecosystem, spec.name, spec.version)
            for spec in specs
            if spec.version is not None and spec.version_kind != "unpinned"
        ]
        return self._advisories.sync_from_osv(
            queries, allow_external=allow_external, post_json=post_json, get_json=get_json
        )

    def get_rulepack_status(self) -> RulepackStatus:
        """Inspect the active declarative rulepack and rollback availability (offline)."""
        return self._rulepacks.status()

    def verify_rulepack_file(
        self, relative_path: str, *, root: Path | None = None
    ) -> RulepackVerifyReceipt:
        """Verify schema, SHA-256 integrity, and anti-ReDoS rules of a local JSON pack."""
        return self._rulepacks.verify_file(Path.cwd() if root is None else root, relative_path)

    def install_rulepack_file(
        self, relative_path: str, *, root: Path | None = None
    ) -> RulepackActionReceipt:
        """Verify, stage, and atomically activate a local declarative JSON rulepack."""
        return self._rulepacks.install_file(Path.cwd() if root is None else root, relative_path)

    def rollback_rulepack(self) -> RulepackActionReceipt:
        """Atomically revert to the previous rulepack version or built-in pack."""
        return self._rulepacks.rollback()

    def evaluate_builtin_corpus(self, corpus: BuiltinCorpus = BuiltinCorpus.baseline) -> EvaluationReport:
        """Measure fixed synthetic references locally without creating analysis records."""
        return evaluate_corpus(load_builtin_corpus(corpus))

    def evaluate_local_corpus(self, relative_path: str, *,
                              root: Path | None = None) -> ExternalEvaluationReceipt:
        """Compare supplied synthetic references without creating database records."""
        return evaluate_local_corpus(Path.cwd() if root is None else root, relative_path)

    def scan_local_file(self, relative_path: str, *, root: Path | None = None) -> LocalScanReport:
        """Inspect one file relative to the caller's authorized local root; do not persist it."""
        return scan_local_file(Path.cwd() if root is None else root, relative_path)

    def create_local_scan(self, relative_path: str, *, root: Path | None = None) -> ScanCase:
        return self._repository.save_local_scan(self.scan_local_file(relative_path, root=root))

    def create_source_scan(self, label: str, content: bytes) -> ScanCase:
        return self._repository.save_local_scan(scan_source_bytes(label, content))

    def get_local_scan(self, analysis_id: str, revision: int | None = None) -> ScanCase | None:
        return self._repository.get_local_scan(analysis_id, revision)

    def list_local_scans(self, *, limit: int = 25, offset: int = 0) -> list[ScanCase]:
        return self._repository.list_local_scans(limit=limit, offset=offset)

    def create_directory_scan(
        self, relative_path: str = ".", *, root: Path | None = None
    ) -> ProjectScanCase:
        active_pack, _ = self._rulepacks.load_active()
        active_advisories, _ = self._advisories.load_active()
        report = scan_local_directory(
            Path.cwd() if root is None else root,
            relative_path,
            rulepack=active_pack,
            advisory_pack=active_advisories,
        )
        return self._repository.save_project_scan(report)

    def create_zip_scan(self, label: str, archive_bytes: bytes) -> ProjectScanCase:
        active_pack, _ = self._rulepacks.load_active()
        active_advisories, _ = self._advisories.load_active()
        return self._repository.save_project_scan(
            scan_zip_bytes(
                label, archive_bytes, rulepack=active_pack, advisory_pack=active_advisories
            )
        )

    def create_local_zip_scan(
        self, relative_path: str, *, root: Path | None = None
    ) -> ProjectScanCase:
        active_pack, _ = self._rulepacks.load_active()
        active_advisories, _ = self._advisories.load_active()
        report = scan_local_zip(
            Path.cwd() if root is None else root,
            relative_path,
            rulepack=active_pack,
            advisory_pack=active_advisories,
        )
        return self._repository.save_project_scan(report)

    def get_project_scan(
        self, analysis_id: str, revision: int | None = None
    ) -> ProjectScanCase | None:
        return self._repository.get_project_scan(analysis_id, revision)

    def list_project_scans(self, *, limit: int = 25, offset: int = 0) -> list[ProjectScanCase]:
        return self._repository.list_project_scans(limit=limit, offset=offset)

    def export_project_sarif(
        self, analysis_id: str, revision: int | None = None
    ) -> dict:
        case = self.get_project_scan(analysis_id, revision)
        if case is None:
            raise LookupError("project_scan_not_found")
        return project_case_to_sarif(case)

    def export_local_scan_sarif(
        self, analysis_id: str, revision: int | None = None
    ) -> dict:
        case = self.get_local_scan(analysis_id, revision)
        if case is None:
            raise LookupError("local_scan_not_found")
        return scan_case_to_sarif(case)

    def export_sarif(self, analysis_id: str, revision: int | None = None) -> dict:
        if analysis_id.startswith("proj-"):
            return self.export_project_sarif(analysis_id, revision)
        if analysis_id.startswith("scan-"):
            return self.export_local_scan_sarif(analysis_id, revision)
        raise LookupError("analysis_not_found")

    def run_ci_scan(
        self,
        target: str = ".",
        *,
        is_zip: bool = False,
        policy: CiPolicyMode = "fail",
        fail_on: CiSeverityThreshold = "high",
        strict_partial: bool = False,
        sarif_out: str | None = None,
        save: bool = True,
        root: Path | None = None,
    ) -> CiPolicyResult:
        """Run a non-interactive CI/CD project scan with explicit policy and optional SARIF output."""
        base_root = Path.cwd() if root is None else root
        active_pack, _ = self._rulepacks.load_active()
        active_advisories, _ = self._advisories.load_active()
        if is_zip:
            report = scan_local_zip(
                base_root, target, rulepack=active_pack, advisory_pack=active_advisories
            )
        else:
            report = scan_local_directory(
                base_root, target, rulepack=active_pack, advisory_pack=active_advisories
            )
        analysis_id: str | None = None
        if save:
            case = self._repository.save_project_scan(report)
            analysis_id = case.id
        written_sarif: str | None = None
        if sarif_out is not None:
            sarif_doc = project_report_to_sarif(report, analysis_id=analysis_id)
            written_sarif = write_sarif_file(base_root, sarif_out, sarif_doc)
        return evaluate_ci_policy(
            report,
            policy=policy,
            fail_on=fail_on,
            strict_partial=strict_partial,
            analysis_id=analysis_id,
            sarif_output=written_sarif,
        )

    def answer_local_scan(self, analysis_id: str, request: MonitorAnswerRequest) -> ScanAnswerReceipt:
        return self._repository.answer_local_scan(analysis_id, request)

    def get_coordinator(self, analysis_id: str, revision: int | None = None) -> CoordinatorState:
        case = self.get_local_scan(analysis_id, revision)
        if case is None:
            raise LookupError("local_scan_not_found")
        return case.coordinator_state()

    def coordinate_source(self, analysis_id: str, content: bytes,
                          signal_fingerprint: str | None = None) -> CoordinatorState:
        case = self.get_local_scan(analysis_id)
        if case is None:
            raise LookupError("local_scan_not_found")
        check_source_identity(case.report, content)
        selected = case.report.selected_signals(signal_fingerprint)
        pending = {task.signal_fingerprint for task in case.coordinator_state().tasks
                   if task.stage == "pending"}
        errors = {}
        for signal in selected:
            fingerprint = signal.fingerprint
            if fingerprint not in pending:
                continue
            try:
                result = investigate_finding(case.report, content, fingerprint, case.source_review)
            except (SourceReviewError, LineageError) as error:
                if signal_fingerprint is not None:
                    raise
                errors[fingerprint] = str(error)
                continue
            case = self._repository.save_finding_result(analysis_id, fingerprint, result)
        state = self.get_coordinator(analysis_id)
        state.errors = errors
        return state

    def coordinate_local_file(self, analysis_id: str, relative_path: str,
                              signal_fingerprint: str | None = None, *, root: Path | None = None) -> CoordinatorState:
        _, content = load_local_source(Path.cwd() if root is None else root, relative_path)
        return self.coordinate_source(analysis_id, content, signal_fingerprint)

    def get_llm_status(self, provider: str | None = None) -> ProviderStatus:
        """Read local provider configuration without network calls or secret exposure."""
        return demo_harness(provider).status()

    def investigate_case_finding(
        self,
        analysis_id: str,
        signal_fingerprint: str,
        *,
        provider: str = "mock",
        allow_external: bool = False,
    ) -> ScanCase:
        """Propose context and a checkable premise for one inconclusive case finding."""
        if provider not in AGENT_PROVIDERS:
            raise LLMError("llm_unknown_provider")
        case = self.get_local_scan(analysis_id)
        if case is None:
            raise LookupError("local_scan_not_found")
        finding = case.finding_for_signal(signal_fingerprint)
        context = TraceContext.from_finding(finding)
        existing = case.agent_assessments.get(signal_fingerprint)
        if existing is not None and existing.proposal.run.provider == provider:
            return case
        harness = configured_harness(mock_proposal_for_context(context), provider)
        proposal = FindingInvestigator(harness).investigate(
            finding, allow_external=allow_external, with_premise=True
        )
        return self._repository.save_agent_proposal(analysis_id, signal_fingerprint, proposal)

    def verify_case_finding_proposal(
        self, analysis_id: str, signal_fingerprint: str, content: bytes
    ) -> ScanCase:
        """Independently check the saved agent premise against re-supplied original bytes."""
        case = self.get_local_scan(analysis_id)
        if case is None:
            raise LookupError("local_scan_not_found")
        check_source_identity(case.report, content)
        if all(item.fingerprint != signal_fingerprint for item in case.report.signals):
            raise LookupError("scan_signal_not_found")
        existing = case.agent_assessments.get(signal_fingerprint)
        if existing is None:
            raise VerificationError("verification_proposal_required")
        if existing.verification is not None:
            return case
        verification = VerificationAgent().verify(
            existing.proposal, case.report.source.relative_path, content
        )
        return self._repository.save_agent_verification(
            analysis_id, signal_fingerprint, verification
        )

    def verify_local_case_finding(
        self,
        analysis_id: str,
        relative_path: str,
        signal_fingerprint: str,
        *,
        root: Path | None = None,
    ) -> ScanCase:
        _, content = load_local_source(Path.cwd() if root is None else root, relative_path)
        return self.verify_case_finding_proposal(analysis_id, signal_fingerprint, content)

    def trace_source_bytes(self, analysis_id: str, content: bytes,
                           submission_id: UUID) -> ArgumentInvestigationReceipt:
        case = self.get_local_scan(analysis_id)
        if case is None:
            raise LookupError("local_scan_not_found")
        original_lineage_bytes(case.report, content)
        require_corroboration(case.source_review)
        previous = self._repository.get_argument_receipt(submission_id)
        if previous is not None:
            if previous.analysis_id != analysis_id:
                raise LineageError("lineage_submission_conflict")
            return previous
        if case.argument_investigation is not None:
            raise LineageError("lineage_already_recorded")
        investigation = investigate_argument(case.report, content, case.source_review)
        return self._repository.save_argument_investigation(analysis_id, submission_id, investigation)

    def trace_local_source(self, analysis_id: str, relative_path: str,
                           submission_id: UUID, *, root: Path | None = None) -> ArgumentInvestigationReceipt:
        _, content = load_local_source(Path.cwd() if root is None else root, relative_path)
        return self.trace_source_bytes(analysis_id, content, submission_id)

    def review_source_bytes(self, analysis_id: str, content: bytes,
                            submission_id: UUID) -> SourceReviewReceipt:
        case = self.get_local_scan(analysis_id)
        if case is None:
            raise LookupError("local_scan_not_found")
        ensure_original_bytes(case.report, content)
        previous = self._repository.get_source_review_receipt(submission_id)
        if previous is not None:
            if previous.analysis_id != analysis_id:
                raise SourceReviewError("source_review_submission_conflict")
            return previous
        if case.source_review is not None:
            raise SourceReviewError("source_review_already_recorded")
        review = review_original_source(case.report, content)
        return self._repository.save_source_review(analysis_id, submission_id, review)

    def review_local_source(self, analysis_id: str, relative_path: str,
                            submission_id: UUID, *, root: Path | None = None) -> SourceReviewReceipt:
        _, content = load_local_source(Path.cwd() if root is None else root, relative_path)
        return self.review_source_bytes(analysis_id, content, submission_id)

    def create_demo_analysis(self) -> AnalysisReport:
        report = self._build_demo_report(Analysis())
        self._repository.save_report(report)
        return report

    @staticmethod
    def _build_demo_report(analysis: Analysis) -> AnalysisReport:
        evidence = Evidence(
            id=EVIDENCE_ID,
            kind="demo_fixture",
            description=EVIDENCE_DESCRIPTION,
            source="sentinelforge://fixtures/demo",
        )
        report = AnalysisReport(
            analysis=analysis,
            findings=[
                Finding(
                    id=FINDING_ID,
                    title=FINDING_TITLE,
                    description=FINDING_DESCRIPTION,
                    evidence_ids=[evidence.id],
                )
            ],
            evidence=[evidence],
            human_statements=[
                HumanStatement(
                    id=STATEMENT_ID,
                    question=STATEMENT_QUESTION,
                    text=STATEMENT_TEXT,
                    actor="demo-user",
                    role="developer",
                    created_at=analysis.created_at,
                    effect=STATEMENT_EFFECT,
                )
            ],
            limitations=list(LIMITATIONS),
        )
        return report

    def create_demo_workflow(
        self, fixture_id: DemoFixtureId = "auth-disabled", *, monitored: bool = False
    ) -> WorkflowCheckpoint:
        request = SimulationStartRequest(fixture_id=fixture_id, monitored=monitored)
        checkpoint = WorkflowCheckpoint()
        self._repository.create_workflow(
            checkpoint, simulation=SimulationTrace(fixture_id=request.fixture_id),
            monitored=request.monitored,
        )
        return checkpoint

    def get_monitor_questions(self, analysis_id: str) -> list[MonitorQuestion]:
        return self._repository.get_monitor_questions(analysis_id)

    def answer_monitor_question(
        self, analysis_id: str, question_id: str, request: MonitorAnswerRequest
    ) -> MonitorAnswerReceipt:
        return self._repository.answer_monitor_question(analysis_id, question_id, request)

    def get_simulation(
        self, analysis_id: str, *, checkpoint_version: int | None = None
    ) -> SimulationTrace | None:
        return self._repository.get_simulation(analysis_id, checkpoint_version=checkpoint_version)

    def get_workflow(self, analysis_id: str) -> WorkflowCheckpoint | None:
        return self._repository.get_workflow(analysis_id)

    def advance_demo_workflow(
        self, analysis_id: str, *, expected_version: int
    ) -> WorkflowCheckpoint:
        checkpoint = self.get_workflow(analysis_id)
        final_report = None
        if checkpoint is not None:
            final_report = self._build_demo_report(
                Analysis(id=analysis_id, created_at=checkpoint.created_at)
            )
        return self._repository.advance_workflow(
            analysis_id, expected_version=expected_version, final_report=final_report
        )

    def get_report(self, analysis_id: str) -> AnalysisReport | None:
        return self._repository.get_report(analysis_id)

    def get_revision(
        self, analysis_id: str, revision: int | None = None
    ) -> ReportRevision | None:
        return self._repository.get_revision(analysis_id, revision)

    def add_demo_limitation(
        self, analysis_id: str, *, expected_revision: int, limitation: str
    ) -> ReportRevision:
        # Build from the requested snapshot so a retry produces identical content.
        snapshot = self.get_revision(analysis_id, expected_revision)
        if snapshot is None:
            if self.get_revision(analysis_id) is None:
                raise LookupError("analysis_not_found")
            raise ReportConflictError("report_revision_conflict")
        report = snapshot.report.model_copy(deep=True)
        report.limitations.append(limitation)
        revision = self.append_report_revision(report, expected_revision=expected_revision)
        return ReportRevision(revision=revision, report=report)

    def append_report_revision(
        self,
        report: AnalysisReport,
        *,
        expected_revision: int,
    ) -> int:
        return self._repository.append_report_revision(
            report,
            expected_revision=expected_revision,
        )
