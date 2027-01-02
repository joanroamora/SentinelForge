"""Typer CLI adapter over the shared AnalysisService."""

from enum import Enum
from pathlib import Path
from typing import Annotated, cast
from uuid import UUID

import typer
from pydantic import ValidationError

from .advisory_pack import AdvisoryPackError
from .argument_lineage import LineageError
from .ci_gate import CiPolicyMode, CiSeverityThreshold
from .evaluation import EvaluationError
from .evaluation_contracts import BuiltinCorpus
from .investigator import ArgumentForm, InvestigationError
from .investigator_examples import InvestigationExample, investigate_example
from .llm import LLMError
from .llm.demo import demo_harness, run_demo
from .local_source import LocalSourceError
from .monitor import MonitorAnswerRequest, MonitorConflictError
from .project_scan import ProjectScanError
from .rulepack import RulepackError
from .sarif import SarifExportError, write_sarif_file
from .service import AnalysisService
from .simulation import DemoFixtureId
from .source_review import SourceReviewError
from .terminal import OUTPUT_FORMAT, OutputFormat, console, emit, human_output
from .terminal_logo import ANIMATION_ENABLED, show_logo
from .verification_examples import verify_example
from .verifier import VerificationError
from .workflow import WorkflowConflictError

app = typer.Typer(help="Demo y análisis estático local acotado de SentinelForge.",
                  pretty_exceptions_show_locals=False)


class DemoFixtureOption(str, Enum):
    auth_disabled = "auth-disabled"
    auth_enabled = "auth-enabled"
    source_missing = "source-missing"


class CiPolicyOption(str, Enum):
    fail = "fail"
    warn = "warn"
    pass_mode = "pass"


class CiSeverityOption(str, Enum):
    critical = "critical"
    high = "high"
    warning = "warning"
    info = "info"
    none = "none"


@app.callback()
def main(output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
         no_animation: Annotated[bool, typer.Option("--no-animation")] = False) -> None:
    """CLI de SentinelForge AI."""
    OUTPUT_FORMAT.set(output)
    ANIMATION_ENABLED.set(not no_animation)


@app.command()
def logo(seconds: Annotated[float, typer.Option(min=0.1, max=30)] = 6,
         output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Muestra el emblema SF 3D girando sobre el eje vertical; no ejecuta análisis."""
    if not human_output(output):
        emit({"logo": "SF", "axis": "Y", "animation": False}, OutputFormat.json)
        return
    term = console()
    try:
        show_logo(term, seconds=seconds)
    except KeyboardInterrupt as error:
        raise typer.Exit(code=130) from error
    term.print(" SENTINELFORGE / LOCAL WORKSPACE", style="bold cyan")


@app.command()
def llm_status(
    provider: Annotated[str | None, typer.Option(help="Proveedor registrado, por ejemplo gemini.")] = None,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Consulta la configuración local sin llamar al proveedor ni mostrar la clave."""
    try:
        result = demo_harness(provider).status()
    except LLMError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def llm_demo(
    provider: Annotated[str | None, typer.Option(help="Proveedor registrado, por ejemplo gemini.")] = None,
    allow_external: Annotated[bool, typer.Option(
        "--allow-external", help="Autoriza enviar solo la demo sintética al proveedor configurado."
    )] = False,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Prueba el proveedor con datos sintéticos sin consultar expedientes."""
    try:
        result = run_demo(provider, allow_external=allow_external)
    except LLMError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command("investigate-example")
def investigate_example_cli(
    example: InvestigationExample,
    provider: Annotated[str, typer.Option(help="Usa mock sin conexión o selecciona gemini.")] = "mock",
    with_premise: Annotated[bool, typer.Option("--with-premise", help="Solicita una premisa verificable (v2).")] = False,
    allow_external: Annotated[bool, typer.Option(
        "--allow-external", help="Autoriza enviar las categorías del trazado sintético."
    )] = False,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Pide una hipótesis y una pregunta para un recorrido sintético inconcluso."""
    try:
        result = investigate_example(example, provider=provider, allow_external=allow_external,
                                     with_premise=with_premise)
    except (EvaluationError, SourceReviewError, LineageError, InvestigationError, LLMError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command("verify-example")
def verify_example_cli(
    example: InvestigationExample,
    receipt: Annotated[str | None, typer.Option(help="JSON relativo a .local/investigator/.")] = None,
    check: Annotated[ArgumentForm | None, typer.Option(help="Premisa a contrastar solo para recibos v1.")] = None,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Contrasta una premisa con el ejemplo original. Sin conexión ni cambios en expedientes."""
    try:
        result = verify_example(example, receipt=receipt, check=check)
    except (EvaluationError, SourceReviewError, LineageError, InvestigationError,
            VerificationError, LLMError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def evaluate(output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
             corpus: Annotated[BuiltinCorpus, typer.Option(help="Corpus empaquetado; no recibe rutas externas.")] = BuiltinCorpus.baseline) -> None:
    """Evalúa referencias sintéticas fijas de detección y trazado; no ejecuta las fixtures."""
    try:
        if human_output(output):
            with console().status("Evaluando detección, corroboración y trazado locales…", spinner="dots"):
                result = AnalysisService().evaluate_builtin_corpus(corpus)
        else:
            result = AnalysisService().evaluate_builtin_corpus(corpus)
    except EvaluationError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)
    if result.acceptance != "pass":
        raise typer.Exit(code=2 if result.acceptance == "error" else 1)


@app.command()
def evaluate_file(file: str,
                  output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Compara todas las referencias de un JSON local; su autoría queda sin autenticar."""
    try:
        if human_output(output):
            with console().status("Contrastando referencias aportadas localmente…", spinner="dots"):
                result = AnalysisService().evaluate_local_corpus(file)
        else:
            result = AnalysisService().evaluate_local_corpus(file)
    except EvaluationError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)
    if result.acceptance != "pass":
        raise typer.Exit(code=2 if result.acceptance == "error" else 1)


@app.command()
def scan_file(file: str, output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Inspecciona un .py relativo al directorio actual sin ejecutar su código."""
    report = AnalysisService().scan_local_file(file)
    emit(report, output)
    if report.status == "ERROR":
        raise typer.Exit(code=2)


@app.command()
def scan(file: str, output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Analiza un .py y guarda un expediente local recuperable."""
    try:
        if human_output(output):
            with console().status("Inspeccionando archivo y guardando expediente…", spinner="dots"):
                case = AnalysisService().create_local_scan(file)
        else:
            case = AnalysisService().create_local_scan(file)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(case, output)
    if case.status == "ERROR":
        raise typer.Exit(code=2)


@app.command()
def scan_dir(
    directory: Annotated[str, typer.Argument(help="Directorio relativo al proyecto actual.")] = ".",
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Analiza un directorio local de forma acotada (sin seguir symlinks ni ejecutar código)."""
    try:
        if human_output(output):
            with console().status("Inspeccionando directorio y guardando expediente…", spinner="dots"):
                case = AnalysisService().create_directory_scan(directory)
        else:
            case = AnalysisService().create_directory_scan(directory)
    except (ProjectScanError, LocalSourceError, RulepackError, AdvisoryPackError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(case, output)
    if case.status == "ERROR":
        raise typer.Exit(code=2)


@app.command()
def scan_zip(
    file: str,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Analiza un archivo .zip local en memoria (sin extraer a disco ni ejecutar código)."""
    try:
        if human_output(output):
            with console().status("Inspeccionando archivo ZIP en memoria…", spinner="dots"):
                case = AnalysisService().create_local_zip_scan(file)
        else:
            case = AnalysisService().create_local_zip_scan(file)
    except (ProjectScanError, LocalSourceError, RulepackError, AdvisoryPackError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(case, output)
    if case.status == "ERROR":
        raise typer.Exit(code=2)


@app.command()
def rules_status(
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Muestra el rulepack declarativo activo, su SHA-256 y las familias de reglas habilitadas."""
    try:
        result = AnalysisService().get_rulepack_status()
    except RulepackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def rules_verify(
    file: str,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Verifica esquema, SHA-256 y regex anti-ReDoS de un rulepack JSON local sin instalarlo."""
    try:
        result = AnalysisService().verify_rulepack_file(file)
    except RulepackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def rules_install(
    file: str,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Valida e instala atómicamente un rulepack JSON local con soporte de rollback."""
    try:
        result = AnalysisService().install_rulepack_file(file)
    except RulepackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def rules_rollback(
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Revierte atómicamente al rulepack anterior o al paquete integrado."""
    try:
        result = AnalysisService().rollback_rulepack()
    except RulepackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def advisories_status(
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Muestra el paquete offline de avisos OSV/CVE activo, su SHA-256 y ecosistemas."""
    try:
        result = AnalysisService().get_advisory_status()
    except AdvisoryPackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def advisories_verify(
    file: str,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Verifica esquema, SHA-256 y firma opcional de un paquete de avisos OSV JSON local."""
    try:
        result = AnalysisService().verify_advisory_file(file)
    except AdvisoryPackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def advisories_install(
    file: str,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Valida e instala atómicamente un paquete de avisos OSV JSON local con rollback."""
    try:
        result = AnalysisService().install_advisory_file(file)
    except AdvisoryPackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def advisories_rollback(
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Revierte atómicamente al paquete de avisos OSV anterior o al integrado."""
    try:
        result = AnalysisService().rollback_advisories()
    except AdvisoryPackError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def advisories_sync(
    directory: Annotated[str, typer.Argument(help="Directorio relativo con manifiestos a consultar.")] = ".",
    allow_external: Annotated[bool, typer.Option(
        "--allow-external",
        help="Autoriza enviar solo coordenadas (ecosistema, nombre, versión) a api.osv.dev (sin código ni secretos).",
    )] = False,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Sincroniza avisos OSV.dev para las dependencias del proyecto (requiere --allow-external)."""
    try:
        result = AnalysisService().sync_project_advisories(
            directory, allow_external=allow_external
        )
    except (AdvisoryPackError, ProjectScanError, LocalSourceError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)


@app.command()
def project_scans(
    limit: Annotated[int, typer.Option(min=1, max=100)] = 25,
    offset: Annotated[int, typer.Option(min=0)] = 0,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Lista expedientes de proyecto (directorios y ZIP) guardados en SQLite."""
    emit(AnalysisService().list_project_scans(limit=limit, offset=offset), output)


@app.command()
def project_report(
    analysis_id: str,
    revision: Annotated[int | None, typer.Option(min=1)] = None,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Recupera el informe consolidado de un expediente de proyecto."""
    case = AnalysisService().get_project_scan(analysis_id, revision)
    if case is None:
        typer.echo("project_scan_not_found", err=True)
        raise typer.Exit(code=2)
    emit(case, output)


@app.command()
def export_sarif(
    analysis_id: str,
    revision: Annotated[int | None, typer.Option(min=1)] = None,
    out: Annotated[str | None, typer.Option("--out", help="Ruta relativa .sarif/.json donde guardar.")] = None,
) -> None:
    """Exporta un expediente real (proj-... o scan-...) en formato estándar SARIF 2.1.0."""
    try:
        doc = AnalysisService().export_sarif(analysis_id, revision)
        if out is not None:
            saved = write_sarif_file(Path.cwd(), out, doc)
            emit({"report_type": "sarif_export", "analysis_id": analysis_id, "output_path": saved}, OutputFormat.json)
            return
    except LookupError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    except (SarifExportError, LocalSourceError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(doc, OutputFormat.json)


@app.command()
def ci_scan(
    target: Annotated[str, typer.Argument(help="Directorio relativo o archivo .zip (con --zip).")] = ".",
    is_zip: Annotated[bool, typer.Option("--zip", help="Interpreta TARGET como archivo .zip en memoria.")] = False,
    policy: Annotated[CiPolicyOption, typer.Option("--policy", help="Política CI/CD: fail, warn o pass.")] = CiPolicyOption.fail,
    fail_on: Annotated[CiSeverityOption, typer.Option("--fail-on", help="Severidad mínima que dispara la política.")] = CiSeverityOption.high,
    strict_partial: Annotated[bool, typer.Option("--strict-partial", help="Devuelve código 3 si el escaneo quedó incompleto.")] = False,
    sarif_out: Annotated[str | None, typer.Option("--sarif-out", help="Exporta SARIF 2.1.0 a una ruta relativa .sarif/.json.")] = None,
    save: Annotated[bool, typer.Option("--save/--no-save", help="Guardar expediente en SQLite local.")] = True,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Modo CI/CD no interactivo: nunca espera stdin; códigos 0=OK/WARN, 1=FAIL, 2=ERROR, 3=PARTIAL."""
    try:
        result = AnalysisService().run_ci_scan(
            target,
            is_zip=is_zip,
            policy=cast(CiPolicyMode, policy.value),
            fail_on=cast(CiSeverityThreshold, fail_on.value),
            strict_partial=strict_partial,
            sarif_out=sarif_out,
            save=save,
        )
    except (ProjectScanError, LocalSourceError, RulepackError, AdvisoryPackError, SarifExportError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(result, output)
    if result.exit_code != 0:
        raise typer.Exit(code=result.exit_code)


@app.command()
def scans(limit: Annotated[int, typer.Option(min=1, max=100)] = 25,
          offset: Annotated[int, typer.Option(min=0)] = 0,
          output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Lista expedientes reales guardados en esta base local."""
    emit(AnalysisService().list_local_scans(limit=limit, offset=offset), output)


@app.command()
def scan_report(analysis_id: str, revision: Annotated[int | None, typer.Option(min=1)] = None,
                output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Recupera la última revisión o una revisión histórica de un expediente real."""
    case = AnalysisService().get_local_scan(analysis_id, revision)
    if case is None:
        typer.echo("local_scan_not_found", err=True)
        raise typer.Exit(code=2)
    emit(case, output)


@app.command()
def scan_coordinator(analysis_id: str,
                     file: Annotated[str | None, typer.Argument(help="Archivo original para reanudar.")] = None,
                     signal: Annotated[str | None, typer.Option(help="Procesa solo esta huella de señal.")] = None,
                     output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Consulta las tareas. Con el archivo original, procesa las alertas pendientes."""
    if signal is not None and file is None:
        raise typer.BadParameter("--signal requiere el archivo original.")
    service = AnalysisService()
    try:
        state = (service.get_coordinator(analysis_id) if file is None else
                 service.coordinate_local_file(analysis_id, file, signal))
    except (LookupError, LocalSourceError, SourceReviewError, LineageError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(state, output)
    if state.errors or state.scan_status == "ERROR":
        raise typer.Exit(code=2)


@app.command()
def scan_investigate(
    analysis_id: str,
    signal: Annotated[str, typer.Option(help="Huella de la alerta con recorrido inconcluso.")],
    provider: Annotated[str, typer.Option(help="Usa mock sin conexión o selecciona gemini.")] = "mock",
    allow_external: Annotated[bool, typer.Option(
        "--allow-external",
        help="Autoriza enviar solo categorías cerradas del trazado (sin código) al proveedor.",
    )] = False,
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Ejecuta el agente investigador sobre una alerta inconclusa de un expediente guardado."""
    try:
        case = AnalysisService().investigate_case_finding(
            analysis_id, signal, provider=provider, allow_external=allow_external
        )
    except (LookupError, InvestigationError, LLMError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(case, output)


@app.command()
def scan_verify_agent(
    analysis_id: str,
    file: str,
    signal: Annotated[str, typer.Option(help="Huella de la alerta con propuesta del agente.")],
    output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto,
) -> None:
    """Verifica localmente la premisa del agente contra el AST del archivo original (sin red)."""
    try:
        case = AnalysisService().verify_local_case_finding(analysis_id, file, signal)
    except (LookupError, LocalSourceError, SourceReviewError, VerificationError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(case, output)


@app.command()
def scan_verify(analysis_id: str, file: str, submission_id: Annotated[UUID, typer.Option()],
                output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Corrobora señales con bytes cuyo hash coincide con el original; no ejecuta el archivo."""
    service = AnalysisService()
    try:
        service.review_local_source(analysis_id, file, submission_id)
    except (LookupError, SourceReviewError, LocalSourceError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(service.get_local_scan(analysis_id), output)


@app.command()
def scan_trace(analysis_id: str, file: str, submission_id: Annotated[UUID, typer.Option()],
               output: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.auto) -> None:
    """Rastrea asignaciones del argumento y contrasta cada paso con la fuente original."""
    service = AnalysisService()
    try:
        service.trace_local_source(analysis_id, file, submission_id)
    except (LookupError, LineageError, LocalSourceError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(service.get_local_scan(analysis_id), output)


@app.command()
def scan_answer(analysis_id: str, submission_id: Annotated[UUID, typer.Option()],
                actor: Annotated[str, typer.Option()], role: Annotated[str, typer.Option()],
                text: Annotated[str, typer.Option()]) -> None:
    """Guarda una respuesta humana sin verificar; nunca espera stdin."""
    try:
        receipt = AnalysisService().answer_local_scan(analysis_id, MonitorAnswerRequest(
            submission_id=submission_id, actor=actor, role=role, text=text))
    except (ValidationError, LookupError, MonitorConflictError) as error:
        typer.echo("invalid_monitor_answer" if isinstance(error, ValidationError) else str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(receipt)


@app.command()
def demo() -> None:
    """Imprime un reporte ficticio; no analiza el proyecto actual."""
    report = AnalysisService().create_demo_analysis()
    emit(report)


@app.command()
def workflow_start(
    fixture_id: Annotated[DemoFixtureOption, typer.Option()] = DemoFixtureOption.auth_disabled,
    monitored: Annotated[bool, typer.Option()] = False,
) -> None:
    """Inicia un ciclo simulado persistente; no ejecuta escáneres."""
    checkpoint = AnalysisService().create_demo_workflow(
        fixture_id=cast(DemoFixtureId, fixture_id.value), monitored=monitored
    )
    emit(checkpoint)


@app.command()
def workflow_questions(analysis_id: str) -> None:
    """Lista preguntas persistentes sin esperar entrada interactiva."""
    try:
        questions = AnalysisService().get_monitor_questions(analysis_id)
    except LookupError as error:
        typer.echo("analysis_not_found", err=True)
        raise typer.Exit(code=2) from error
    emit(questions)


@app.command()
def workflow_answer(
    analysis_id: str,
    question_id: str,
    submission_id: Annotated[UUID, typer.Option()],
    actor: Annotated[str, typer.Option()],
    role: Annotated[str, typer.Option()],
    text: Annotated[str, typer.Option()],
) -> None:
    """Registra una declaración humana sin promoverla a evidencia confirmada."""
    try:
        request = MonitorAnswerRequest(
            submission_id=submission_id, actor=actor, role=role, text=text
        )
        receipt = AnalysisService().answer_monitor_question(analysis_id, question_id, request)
    except ValidationError as error:
        typer.echo("invalid_monitor_answer", err=True)
        raise typer.Exit(code=2) from error
    except LookupError as error:
        typer.echo("monitor_question_not_found", err=True)
        raise typer.Exit(code=2) from error
    except MonitorConflictError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    emit(receipt)


@app.command()
def workflow_investigation(
    analysis_id: str,
    checkpoint_version: Annotated[int | None, typer.Option(min=1)] = None,
) -> None:
    """Consulta señal, hipótesis y verificación simuladas de un ciclo."""
    simulation = AnalysisService().get_simulation(
        analysis_id, checkpoint_version=checkpoint_version
    )
    if simulation is None:
        typer.echo("simulation_not_found", err=True)
        raise typer.Exit(code=2)
    emit(simulation)


@app.command()
def workflow_status(analysis_id: str) -> None:
    """Consulta el último estado guardado de un ciclo simulado."""
    checkpoint = AnalysisService().get_workflow(analysis_id)
    if checkpoint is None:
        typer.echo("workflow_not_found", err=True)
        raise typer.Exit(code=2)
    emit(checkpoint)


@app.command()
def workflow_advance(
    analysis_id: str,
    expected_version: int = typer.Option(..., min=1),
) -> None:
    """Avanza una fase; reintentar la misma versión conserva su resultado."""
    try:
        checkpoint = AnalysisService().advance_demo_workflow(
            analysis_id, expected_version=expected_version
        )
    except LookupError as error:
        typer.echo("workflow_not_found", err=True)
        raise typer.Exit(code=2) from error
    except WorkflowConflictError as error:
        typer.echo("workflow_version_conflict", err=True)
        raise typer.Exit(code=2) from error
    emit(checkpoint)


if __name__ == "__main__":
    app()
