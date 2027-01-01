"""Bridge real ScanCase inconclusive traces with FindingInvestigator and VerificationAgent."""

import hashlib
import json
from typing import Literal, Self

from pydantic import Field, model_validator

from .contracts import Contract
from .investigator import (
    ArgumentForm,
    CheckableProposal,
    InvestigatorReport,
    TraceContext,
)
from .verifier import VerificationReport

AGENT_PROVIDERS = ("mock", "gemini")


def canonical_proposal_sha256(proposal: InvestigatorReport) -> str:
    canonical = json.dumps(proposal.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


class AgentInvestigateRequest(Contract):
    provider: Literal["mock", "gemini"] = "mock"
    allow_external: bool = Field(default=False, strict=True)


class AgentFindingAssessment(Contract):
    """Unverified LLM proposal paired with optional independent AST premise verification."""

    proposal: InvestigatorReport
    verification: VerificationReport | None = None

    @model_validator(mode="after")
    def proposal_and_verification_match(self) -> Self:
        if self.proposal.schema_version != "2.0" or not isinstance(
            self.proposal.run.output, CheckableProposal
        ):
            raise ValueError("agent_assessment_requires_v2_proposal")
        if self.verification is not None and (
            self.verification.signal_fingerprint != self.proposal.signal_fingerprint
            or self.verification.proposal_sha256 != canonical_proposal_sha256(self.proposal)
            or self.verification.premise_source != "proposal"
        ):
            raise ValueError("agent_assessment_verification_mismatch")
        return self


_MOCK_BY_REASON = {
    "callee_not_followed": CheckableProposal(
        hypothesis="El valor del comando podría provenir de lo que devuelve otra función no seguida.",
        missing_context="Falta conocer qué entradas recibe la función invocada y cómo construye su retorno.",
        question="¿Qué datos utiliza la función previa para construir el valor que devuelve?",
        premise=ArgumentForm.call_result,
    ),
    "control_flow_or_opaque_statement": CheckableProposal(
        hypothesis="El argumento podría cambiar según una rama condicional u otra sentencia de control.",
        missing_context="Falta saber qué condiciones controlan las asignaciones previas a la llamada.",
        question="¿Qué condición determina el valor asignado antes de ejecutar subprocess?",
        premise=ArgumentForm.conditional_assignment,
    ),
    "expression_out_of_scope": CheckableProposal(
        hypothesis="El comando podría construirse mediante una expresión compuesta fuera del trazador simple.",
        missing_context="Falta identificar qué partes variables intervienen en la expresión del argumento.",
        question="¿De dónde procede cada parte variable de la expresión que forma el comando?",
        premise=ArgumentForm.compound_expression,
    ),
    "function_out_of_scope": CheckableProposal(
        hypothesis="La llamada está fuera del ámbito de función admitido; el trazador no estableció el origen.",
        missing_context="Falta saber si el argumento es texto constante directo o se calcula antes.",
        question="¿El valor del comando se escribe directamente en la llamada o se calcula antes?",
        premise=ArgumentForm.unknown,
    ),
}


def mock_proposal_for_context(context: TraceContext) -> CheckableProposal:
    """Offline deterministic reply keyed solely on closed-vocabulary TraceContext.reason."""
    return _MOCK_BY_REASON[context.reason]
