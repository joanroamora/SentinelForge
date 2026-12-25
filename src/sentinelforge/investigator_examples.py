"""Run one bundled example through the existing local coordinator before asking for context."""

from enum import Enum

from .coordination import investigate_finding
from .evaluation import load_builtin_corpus
from .evaluation_contracts import BuiltinCorpus
from .investigator import (
    ArgumentForm,
    CheckableProposal,
    FindingInvestigator,
    InvestigationError,
    InvestigationProposal,
    InvestigatorReport,
)
from .llm import configured_harness
from .local_scan import scan_source_bytes


class InvestigationExample(str, Enum):
    call = "call-result"
    branch = "branch-inconclusive"
    expression = "expression-inconclusive"
    module = "module-trace-boundary"


# Offline answers only. Neither these examples nor the reference labels enter the prompt.
_MOCK = {
    InvestigationExample.call: InvestigationProposal(
        hypothesis="El valor podría depender de los datos que recibe otra función.",
        missing_context="Falta saber cómo se determina el valor devuelto.",
        question="¿Qué datos utiliza la otra función para construir el valor que devuelve?",
    ),
    InvestigationExample.branch: InvestigationProposal(
        hypothesis="El origen podría variar según el camino que siga el programa.",
        missing_context="Falta identificar qué operaciones pueden cambiar el valor antes de la llamada.",
        question="¿En qué situaciones cambia el valor que llega al comando?",
    ),
    InvestigationExample.expression: InvestigationProposal(
        hypothesis="La expresión podría combinar valores de orígenes diferentes.",
        missing_context="Falta conocer qué partes de la expresión pueden variar.",
        question="¿De dónde procede cada parte variable de la expresión?",
    ),
    InvestigationExample.module: InvestigationProposal(
        hypothesis="El valor podría establecerse fuera de la función que el analizador puede seguir.",
        missing_context="Falta conocer el lugar donde se inicializa el valor.",
        question="¿Dónde se define el valor antes de llegar a la llamada?",
    ),
}


def example_source(example: InvestigationExample) -> bytes:
    corpus = load_builtin_corpus(BuiltinCorpus.baseline)
    case = next((item for item in corpus.cases if item.id == example.value), None)
    if case is None:
        raise InvestigationError("investigator_example_missing")
    return case.source.encode("utf-8")


def investigate_example(example: InvestigationExample, *, provider: str = "mock",
                        allow_external: bool = False, with_premise: bool = False) -> InvestigatorReport:
    content = example_source(example)
    report = scan_source_bytes(example.value + ".py", content)
    if report.status == "ERROR":
        raise InvestigationError("investigator_scan_failed")
    if len(report.signals) != 1:
        raise InvestigationError("investigator_one_signal_required")
    finding = investigate_finding(report, content, report.signals[0].fingerprint, None)
    fixture = _MOCK[example]
    if with_premise:
        # The module example intentionally exercises the false assumption from the first trial.
        premise = {
            InvestigationExample.call: ArgumentForm.call_result,
            InvestigationExample.branch: ArgumentForm.conditional_assignment,
            InvestigationExample.expression: ArgumentForm.compound_expression,
            InvestigationExample.module: ArgumentForm.call_result,
        }[example]
        fields = fixture.model_dump()
        if example == InvestigationExample.module:
            fields["hypothesis"] = "El argumento podría ser el resultado de otra llamada."
        fixture = CheckableProposal(**fields, premise=premise)
    agent = FindingInvestigator(configured_harness(fixture, provider))
    return agent.investigate(finding, allow_external=allow_external, with_premise=with_premise)
