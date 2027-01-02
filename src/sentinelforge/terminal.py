"""Human terminal rendering with an explicit, machine-readable JSON mode."""

import json
import os
import sys
import unicodedata
from contextvars import ContextVar
from enum import Enum

import typer
from pydantic import BaseModel
from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from .terminal_logo import show_logo


class OutputFormat(str, Enum):
    auto = "auto"
    json = "json"
    pretty = "pretty"


OUTPUT_FORMAT: ContextVar[OutputFormat] = ContextVar("output_format", default=OutputFormat.auto)


def human_output(override: OutputFormat = OutputFormat.auto) -> bool:
    selected = OUTPUT_FORMAT.get() if override == OutputFormat.auto else override
    return selected == OutputFormat.pretty or (selected == OutputFormat.auto and sys.stdout.isatty())


def console() -> Console:
    return Console(markup=False, highlight=False, emoji=False, safe_box=True,
                   force_terminal=False if "NO_COLOR" in os.environ else None)


def safe_text(value: object) -> str:
    # Source labels and human context must never inject ANSI/OSC terminal commands or Rich markup.
    text = "".join(char for char in str(value)
                   if char in "\n\t" or unicodedata.category(char) not in {"Cc", "Cf", "Cs"})
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, errors="backslashreplace").decode(encoding)


_TRACE_KINDS = {
    "literal": "Literal (valor omitido)",
    "parameter": "Parámetro de función",
    "call_result": "Resultado de llamada (no seguida)",
    "assignment": "Asignación",
    "sink": "Llamada con shell=True",
    "unknown": "Origen desconocido",
}
_TRACE_RESULTS = {
    "steps_reproduced": "Pasos reproducidos",
    "inconclusive": "Inconcluso",
    "not_reproduced": "No reproducido",
}
_STEP_RESULTS = {
    "reproduced": "reproducido",
    "inconclusive": "inconcluso",
    "not_reproduced": "no reproducido",
}
_REVIEW_LABELS = {
    "pattern_reproduced": "Patrón reproducido",
    "not_reproduced": "No reproducido",
    "inconclusive": "Inconcluso",
}
_PREMISE_FORMS = {
    "literal": "Texto literal directo",
    "call_result": "Resultado de otra llamada",
    "conditional_assignment": "Asignación condicional previa",
    "compound_expression": "Operación binaria directa",
    "unknown": "Sin determinar",
}
_VERIFICATION_RESULTS = {
    "supported": "Respaldada",
    "contradicted": "Contradicha",
    "inconclusive": "Inconclusa",
}
_AGENT_ELIGIBLE_REASONS = {
    "callee_not_followed",
    "control_flow_or_opaque_statement",
    "expression_out_of_scope",
    "function_out_of_scope",
}
_SKIP_REASONS = {
    "ignored_directory": "directorio ignorado",
    "hidden_skipped": "oculto / .env omitido",
    "symlink_skipped": "enlace simbólico omitido",
    "non_regular_file": "archivo especial omitido",
    "file_too_large": "supera 64 KiB",
    "file_limit_exceeded": "supera límite de 100 archivos elegibles",
    "project_size_limit": "supera límite total de 2 MiB",
    "depth_limit_exceeded": "supera profundidad máxima",
    "invalid_path": "ruta no válida omitida",
    "read_error": "error de lectura",
    "scan_timeout_budget": "límite de tiempo del proyecto alcanzado",
}
_FAMILY_LABELS = {
    "F1_COMMAND_INJECTION": "F1 Inyección de comandos",
    "F2_DYNAMIC_EXEC": "F2 Ejecución dinámica",
    "F3_UNSAFE_DESERIALIZATION": "F3 Deserialización insegura",
    "F4_SQL_INJECTION": "F4 Inyección SQL",
    "F5_WEAK_CRYPTO_TLS": "F5 Criptografía / TLS débil",
    "F6_XSS_AND_MEMORY": "F6 XSS / Memoria insegura",
    "SEC_SECRETS": "Secretos redactados",
    "INFRA_DOCKERFILE": "Infraestructura Dockerfile",
}


def _render_trace_tree(term: Console, trace: dict, prefix: str = "") -> None:
    hypothesis, check = trace["hypothesis"], trace["verification"]
    header = "Origen del comando · " + _TRACE_RESULTS[check["result"]]
    if prefix:
        header = f"{prefix} · {header}"
    tree = Tree(Text(header, style="bold cyan"))
    branch = tree
    for step, result in zip(hypothesis["steps"], check["step_results"], strict=True):
        label = (
            _TRACE_KINDS[step["kind"]]
            + (" · " + safe_text(step["symbol"]) if step["symbol"] else "")
            + f" · {step['line']}:{step['column']} · {_STEP_RESULTS[result]}"
        )
        branch = branch.add(Text(label, style="yellow" if result != "reproduced" else ""))
    term.print(Panel(tree, subtitle=hypothesis["reason"], border_style="#24465c"))


def _signal_progress(data: dict) -> tuple[dict[str, str], int]:
    report = data.get("report", data)
    signals = report.get("signals", [])
    source_review = data.get("source_review")
    investigation = data.get("argument_investigation")
    finding_results = data.get("finding_results") or {}
    statuses: dict[str, str] = {}
    completed = 0
    for index, signal in enumerate(signals):
        fingerprint = signal["fingerprint"]
        saved = finding_results.get(fingerprint)
        decision = (
            saved["review"]["decisions"][0]
            if saved is not None
            else (source_review["decisions"][index] if source_review else None)
        )
        trace = (
            saved["investigation"]["traces"][0]
            if saved is not None and saved.get("investigation")
            else (investigation["traces"][index] if investigation else None)
        )
        if trace is not None:
            statuses[fingerprint] = _TRACE_RESULTS[trace["verification"]["result"]]
            completed += 1
        elif decision is not None and decision["result"] != "pattern_reproduced":
            statuses[fingerprint] = _REVIEW_LABELS[decision["result"]]
            completed += 1
        elif decision is not None:
            statuses[fingerprint] = "Patrón corroborado · falta trazado"
        else:
            statuses[fingerprint] = "Pendiente de comprobar"
    return statuses, completed


def payload(value):
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, list):
        return [payload(item) for item in value]
    return value


def emit(value, output: OutputFormat = OutputFormat.auto) -> None:
    data = payload(value)
    if not human_output(output):
        typer.echo(json.dumps(data, ensure_ascii=True, indent=2))
        return
    term = console()
    term.print()
    show_logo(term)
    term.print(Text(" SENTINELFORGE  /  LOCAL WORKSPACE", style="bold cyan"))
    term.print(Text(" Evidencia antes que opinión.\n", style="dim"))
    external = isinstance(data, dict) and data.get("report_type") == "external_reference_evaluation"
    if external:
        provenance = data["provenance"]
        origin = Table.grid(padding=(0, 3)); origin.add_column(style="dim"); origin.add_column(overflow="fold")
        origin.add_row("Archivo", safe_text(data["source_label"]))
        origin.add_row("Autor / rol declarados", safe_text(provenance["actor"] + " / " + provenance["role"]))
        origin.add_row("Procedencia declarada", safe_text(provenance["reference"]))
        origin.add_row("Fecha declarada", provenance["created_at"])
        origin.add_row("Verificación", "Autoría no autenticada · referencias sin auditoría independiente")
        origin.add_row("Política", "Coincidencia de todas las referencias, incluidas las fronteras")
        origin.add_row("Huella del archivo", data["input_sha256"])
        term.print(Panel(origin, title="Referencias externas · entrada local", border_style="cyan"))
        data = {**data["evaluation"], "acceptance": data["acceptance"]}
    if (
        isinstance(data, list)
        and data
        and all(isinstance(item, dict) and item.get("report_type") == "local_project_case"
                for item in data)
    ):
        table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan")
        for column in ("Expediente", "Proyecto", "Tipo", "Archivos", "Señales", "Estado"):
            table.add_column(column, overflow="fold")
        for item in data:
            rep = item["report"]
            table.add_row(
                item["id"][5:17],
                safe_text(rep["project_label"]),
                rep["input_kind"].upper(),
                str(rep["files_scanned"]),
                str(rep["total_signals"]),
                item["status"],
            )
        term.print(Panel(table, title="Expedientes de proyecto · esta página", border_style="#24465c"))
    elif isinstance(data, list) and all(isinstance(item, dict) and "report" in item for item in data):
        table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan")
        for column in ("Expediente", "Archivo", "Señales", "Estado", "Rev."):
            table.add_column(column, overflow="fold")
        for item in data:
            table.add_row(item["id"][5:17], safe_text(item["report"]["source"]["relative_path"]),
                          str(len(item["report"]["signals"])), item["status"], str(item["revision"]))
        term.print(Panel(table, title="Expedientes guardados · esta página", border_style="#24465c"))
        if not data:
            term.print(" No hay expedientes. Empieza con: sentinelforge scan archivo.py")
    elif isinstance(data, dict) and data.get("report_type") in {
        "rulepack_status", "rulepack_verify", "rulepack_install", "rulepack_rollback",
    }:
        status_block = data.get("status", data)
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        if data["report_type"] == "rulepack_verify":
            rows.add_row("Archivo verificado", safe_text(data["source_label"]))
            rows.add_row("Integridad", Text("VALIDO (esquema + SHA-256 + anti-ReDoS)", style="bold cyan"))
            title = "Verificación de rulepack · sin activar cambios"
        elif data["report_type"] in {"rulepack_install", "rulepack_rollback"}:
            rows.add_row("Acción", data["action"])
            if data.get("previous_version"):
                rows.add_row("Versión anterior", safe_text(data["previous_version"]))
            title = (
                "Instalación de rulepack declarativo"
                if data["report_type"] == "rulepack_install"
                else "Rollback de rulepack declarativo"
            )
        else:
            rows.add_row("Origen activo", status_block["active_source"])
            title = "Rulepack declarativo activo · offline-first"
        rows.add_row("Paquete", f"{status_block['pack_id']}@{status_block['pack_version']}")
        rows.add_row("SHA-256", status_block["pack_sha256"])
        rows.add_row(
            "Reglas activas",
            f"{status_block['enabled_rules']} / {status_block['total_rules']}",
        )
        families = status_block.get("rules_by_family") or {}
        if families:
            fam_summary = ", ".join(
                f"{_FAMILY_LABELS.get(k, k)} ({v})" for k, v in families.items()
            )
            rows.add_row("Familias", fam_summary)
        if status_block.get("can_rollback") and status_block.get("rollback_target"):
            rows.add_row("Rollback disponible", safe_text(status_block["rollback_target"]))
        term.print(Panel(rows, title=title, border_style="cyan", padding=(1, 2)))
    elif isinstance(data, dict) and data.get("report_type") in {
        "advisory_pack_status",
        "advisory_pack_verify",
        "advisory_pack_install",
        "advisory_pack_rollback",
        "advisory_pack_sync",
    }:
        status_block = data.get("status", data)
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        if data["report_type"] == "advisory_pack_verify":
            rows.add_row("Archivo verificado", safe_text(data["source_label"]))
            sig_note = (
                " + firma HMAC verificada" if data.get("signature_verified") else ""
            )
            rows.add_row("Integridad", Text(f"VALIDO (esquema + SHA-256{sig_note})", style="bold cyan"))
            title = "Verificación de paquete OSV/CVE · sin activar cambios"
        elif data["report_type"] in {"advisory_pack_install", "advisory_pack_rollback", "advisory_pack_sync"}:
            rows.add_row("Acción", data["action"])
            if data.get("previous_version"):
                rows.add_row("Versión anterior", safe_text(data["previous_version"]))
            if data["report_type"] == "advisory_pack_sync":
                rows.add_row(
                    "Consulta OSV.dev",
                    f"{data.get('queried_packages', 0)} paquete(s) consultado(s) · "
                    f"{data.get('added_advisories', 0)} aviso(s) nuevo(s)",
                )
            title = {
                "advisory_pack_install": "Instalación de paquete de avisos OSV/CVE",
                "advisory_pack_rollback": "Rollback de paquete de avisos OSV/CVE",
                "advisory_pack_sync": "Sincronización OSV.dev (con consentimiento explícito)",
            }[data["report_type"]]
        else:
            rows.add_row("Origen activo", status_block["active_source"])
            title = "Paquete de avisos SCA / OSV activo · offline-first"
        rows.add_row("Paquete", f"{status_block['pack_id']}@{status_block['pack_version']}")
        rows.add_row("SHA-256", status_block["pack_sha256"])
        rows.add_row("Avisos CVE/OSV", str(status_block["total_advisories"]))
        sig_alg = status_block.get("signature_alg", "none")
        sig_txt = (
            f"{sig_alg} ({'verificada' if status_block.get('signature_verified') else 'sin clave local'})"
            if sig_alg != "none"
            else "ninguna (solo SHA-256)"
        )
        rows.add_row("Autenticidad", sig_txt)
        ecos = status_block.get("advisories_by_ecosystem") or {}
        if ecos:
            rows.add_row("Ecosistemas", ", ".join(f"{k} ({v})" for k, v in ecos.items()))
        if status_block.get("can_rollback") and status_block.get("rollback_target"):
            rows.add_row("Rollback disponible", safe_text(status_block["rollback_target"]))
        term.print(Panel(rows, title=title, border_style="cyan", padding=(1, 2)))
    elif isinstance(data, dict) and data.get("report_type") == "ci_policy_result":
        verdict = data["verdict"]
        style = (
            "red" if verdict in {"FAIL", "ERROR"}
            else "yellow" if verdict in {"WARN", "PARTIAL"}
            else "cyan"
        )
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        rows.add_row("Veredicto CI/CD", Text(f"{verdict} (código de salida {data['exit_code']})", style=f"bold {style}"))
        rows.add_row("Motivo", safe_text(data["reason"]))
        rows.add_row("Objetivo", f"{safe_text(data['project_label'])} ({data['input_kind']})")
        rows.add_row(
            "Política",
            f"modo={data['policy']} · umbral>={data['fail_on']} · "
            f"strict-partial={'sí' if data['strict_partial'] else 'no'} · no interactivo",
        )
        rows.add_row("Paquetes", f"{data['rulepack']} · {data['advisory_pack']}")
        rows.add_row(
            "Resumen",
            f"{data['files_scanned']} archivo(s) · {data['code_signals_total']} señal(es) código · "
            f"{data['sca_findings_total']} aviso(s) SCA · "
            f"{data['findings_at_or_above_threshold']} en/sobre umbral",
        )
        counts = data.get("counts_by_severity") or {}
        if counts:
            rows.add_row("Por severidad", ", ".join(f"{k}: {v}" for k, v in counts.items()))
        if data.get("sarif_output"):
            rows.add_row("SARIF 2.1.0", safe_text(data["sarif_output"]))
        if data.get("analysis_id"):
            rows.add_row("Expediente", data["analysis_id"])
        rows.add_row(
            "Revisión pendiente",
            "Sí (hallazgos estáticos sin verificar; CI no espera entrada interactiva)"
            if data.get("pending_review")
            else "No (sin coincidencias en reglas/avisos activos; no garantiza seguridad)",
        )
        term.print(Panel(rows, title="Compuerta CI/CD · SentinelForge", border_style=style, padding=(1, 2)))
    elif isinstance(data, dict) and data.get("report_type") in {
        "local_project_case", "local_project_scan",
    }:
        report = data.get("report", data)
        state = data["status"]
        style = "red" if state == "ERROR" else "yellow" if state == "PARTIAL" else "cyan"
        kind_label = "Archivo ZIP (en memoria)" if report["input_kind"] == "zip" else "Directorio local"
        dep_count = report.get("total_dependency_findings", 0)
        if state == "ERROR":
            state_detail = "ERROR (ningún archivo elegible pudo completarse sin fallo técnico)"
        elif state == "PARTIAL":
            state_detail = (
                f"PARTIAL ({report['total_signals']} señal(es) código, "
                f"{dep_count} aviso(s) SCA, "
                f"{report['files_with_errors']} error(es), "
                f"{report['skipped_total']} omitido(s))"
            )
        else:
            state_detail = "COMPLETED (sin coincidencias en rulepack ni SCA offline; no garantiza seguridad)"
        info = Table.grid(padding=(0, 3))
        info.add_column(style="dim")
        info.add_column(overflow="fold")
        info.add_row("Proyecto", safe_text(report["project_label"]))
        info.add_row("Origen", kind_label)
        info.add_row("Estado", Text(state_detail, style=style))
        info.add_row(
            "Motor",
            f"{report['detector']} v{report['detector_version']} · Python {report['python_version']}",
        )
        rp_sha = (report.get("rulepack_sha256") or "")[:12]
        rp_label = f"{report.get('rulepack_id', 'sentinelforge-core')}@{report.get('rulepack_version', '1.0.0')}"
        if rp_sha:
            rp_label += f" · sha256:{rp_sha}"
        info.add_row("Rulepack", rp_label)
        ap_sha = (report.get("advisory_pack_sha256") or "")[:12]
        ap_label = f"{report.get('advisory_pack_id', 'sentinelforge-osv-core')}@{report.get('advisory_pack_version', '1.0.0')}"
        if ap_sha:
            ap_label += f" · sha256:{ap_sha}"
        info.add_row("Avisos SCA/OSV", ap_label)
        rules_list = report.get("rules") or []
        info.add_row(
            "Reglas evaluadas",
            f"{len(rules_list)} regla(s): " + ", ".join(rules_list[:12])
            + (" ..." if len(rules_list) > 12 else ""),
        )
        info.add_row(
            "Dependencias SCA",
            f"{report.get('dependencies_evaluated', 0)} evaluadas · "
            f"{report.get('dependencies_unversioned', 0)} sin versión · "
            f"{dep_count} aviso(s) CVE/OSV",
        )
        info.add_row("Modo", "Solo lectura · sin extracción a disco · sin ejecución · sin LLM")
        info.add_row(
            "Archivos revisados",
            f"{report['files_scanned']} revisados · {report['files_with_signals']} con señales · "
            f"{report['files_with_errors']} con errores",
        )
        info.add_row(
            "Omitidos / otros",
            f"{report['skipped_total']} omitido(s) · "
            f"{report['non_python_files_ignored']} archivo(s) fuera de alcance",
        )
        info.add_row(
            "Bytes revisados",
            f"{report['total_bytes_scanned']:,} bytes / 2,097,152 máximo",
        )
        info.add_row("SHA-256", report["artifact_sha256"])
        if data.get("id"):
            info.add_row("Expediente", data["id"])
            info.add_row("Revisión", str(data["revision"]))
        term.print(
            Panel(info, title="Informe de proyecto · qué se revisó", border_style=style, padding=(1, 2))
        )
        topology = report.get("topology") or {}
        langs = topology.get("languages") or []
        manifests = topology.get("manifests") or []
        if langs or manifests or topology.get("top_level_dirs"):
            topo_blocks = []
            if langs:
                lt = Table(box=box.SIMPLE, expand=True, header_style="bold cyan")
                for col in ("Lenguaje", "Detectados", "Revisados", "Cobertura"):
                    lt.add_column(col, overflow="fold")
                for entry in langs:
                    if entry["coverage"] == "ast_rules_active":
                        cov = f"AST + secretos ({len(entry['active_rules'])} reglas AST)"
                    elif entry["coverage"] == "secrets_only":
                        cov = f"Secretos redactados ({len(entry['active_rules'])} reglas · sin AST aún)"
                    else:
                        cov = "Solo inventario (sin reglas activas)"
                    lt.add_row(
                        safe_text(entry["display_name"]),
                        str(entry["files_detected"]),
                        str(entry["files_analyzed"]),
                        cov,
                    )
                topo_blocks.append(lt)
            if manifests:
                topo_blocks.append(Text("Manifiestos de paquetes y compilación:", style="bold"))
                for man in manifests[:15]:
                    deps_note = (
                        f" · {man['dependency_count']} dep(s)"
                        if man.get("dependency_count")
                        else ""
                    )
                    topo_blocks.append(
                        Text(
                            f"  - {safe_text(man['relative_path'])} "
                            f"({man['ecosystem']} · {man['kind']}{deps_note})"
                        )
                    )
            hier_parts = []
            if topology.get("top_level_dirs"):
                hier_parts.append("Carpetas raíz: " + ", ".join(safe_text(d) for d in topology["top_level_dirs"][:10]))
            if topology.get("package_roots"):
                hier_parts.append("Raíces de paquete: " + ", ".join(safe_text(r) for r in topology["package_roots"][:8]))
            if topology.get("max_depth"):
                hier_parts.append(f"Profundidad máx.: {topology['max_depth']}")
            if hier_parts:
                topo_blocks.append(Text(" · ".join(hier_parts), style="dim"))
            term.print(
                Panel(
                    Group(*topo_blocks),
                    title=f"Arquitectura detectada ({topology.get('supported_languages', 10)} lenguajes objetivo)",
                    border_style="#24465c",
                )
            )
        flagged = [item for item in report["files"] if item["signals"]]
        if flagged:
            lines = []
            for file_item in flagged:
                lang_tag = file_item.get("language", "python")
                lines.append(
                    Text(f"{safe_text(file_item['relative_path'])} ({lang_tag})", style="bold cyan")
                )
                for signal in file_item["signals"]:
                    loc = (
                        f"línea {signal['line']}:{signal['column']} -> "
                        f"{signal['end_line']}:{signal['end_column']}"
                    )
                    sev = str(signal.get("severity", "warning")).upper()
                    cwe = signal.get("cwe", "")
                    cwe_part = f" · {cwe}" if cwe else ""
                    sig_style = "red" if sev == "CRITICAL" else "yellow"
                    lines.append(
                        Text(
                            f"  - [{signal['rule_id']} · {sev}{cwe_part}] {signal['call']} · "
                            f"{loc} · huella {signal['fingerprint'][:12]} (sin verificar)",
                            style=sig_style,
                        )
                    )
                    lines.append(Text("    " + safe_text(signal["message"]), style="dim"))
                    if signal.get("remediation"):
                        lines.append(
                            Text("    Mitigación: " + safe_text(signal["remediation"]), style="dim")
                        )
                lines.append(Text(""))
            term.print(
                Panel(Group(*lines[:-1]), title="Hallazgos por archivo · riesgo sin verificar",
                      border_style="yellow")
            )
        elif state != "ERROR" and not (report.get("dependency_findings") or []):
            term.print(
                Panel(
                    Group(
                        Text(
                            f"Se revisaron {report['files_scanned']} archivo(s) elegible(s) "
                            f"con el rulepack {rp_label}."
                        ),
                        Text("No se encontraron coincidencias en las reglas activas ni en SCA offline.", style="bold cyan"),
                        Text(
                            "Esto NO revisa flujo entre archivos ni garantiza ausencia de vulnerabilidades.",
                            style="dim",
                        ),
                    ),
                    title="Sin coincidencias en rulepack ni SCA",
                    border_style="cyan",
                )
            )
        dep_findings = report.get("dependency_findings") or []
        if dep_findings:
            dep_lines = []
            for finding in dep_findings:
                sev = str(finding.get("severity", "warning")).upper()
                id_label = (
                    f"{finding['cve_id']} / {finding['advisory_id']}"
                    if finding.get("cve_id")
                    else finding["advisory_id"]
                )
                fix_part = f" -> fix {finding['fixed_version']}" if finding.get("fixed_version") else ""
                basis = (
                    "versión exacta"
                    if finding.get("match_basis") == "exact_version_match"
                    else "límite inferior de rango"
                )
                dstyle = "red" if sev == "CRITICAL" else "yellow"
                dep_lines.append(
                    Text(
                        f"- [{id_label} · {sev}] {finding['ecosystem']} "
                        f"{safe_text(finding['package'])}@{safe_text(finding['evaluated_version'])}"
                        f"{fix_part} ({safe_text(finding['manifest_path'])} · {basis})",
                        style=dstyle,
                    )
                )
                dep_lines.append(Text("  " + safe_text(finding["summary"]), style="dim"))
                dep_lines.append(
                    Text("  Mitigación: " + safe_text(finding["remediation"]), style="dim")
                )
            term.print(
                Panel(
                    Group(*dep_lines),
                    title="Dependencias vulnerables (SCA / OSV · alcanzabilidad sin verificar)",
                    border_style="yellow",
                )
            )
        errored = [item for item in report["files"] if item["status"] == "ERROR"]
        if errored:
            err_lines = [
                Text(
                    f"- {safe_text(item['relative_path'])}: "
                    + ", ".join(err["code"] for err in item["errors"])
                )
                for item in errored
            ]
            term.print(
                Panel(Group(*err_lines), title="Archivos con error técnico", border_style="red")
            )
        if report["skipped"]:
            skip_lines = [
                Text(
                    f"- {safe_text(item['relative_path'])} · "
                    + _SKIP_REASONS.get(item["reason"], item["reason"])
                )
                for item in report["skipped"][:30]
            ]
            if report["skipped_total"] > 30:
                skip_lines.append(
                    Text(
                        f"... y {report['skipped_total'] - 30} entrada(s) omitida(s) adicional(es).",
                        style="dim",
                    )
                )
            term.print(
                Panel(Group(*skip_lines), title="Entradas omitidas (transparencia de alcance)",
                      border_style="#24465c")
            )
        if report.get("limitations"):
            limits = [Text("- " + safe_text(item)) for item in report["limitations"]]
            term.print(
                Panel(Group(*limits), title="Alcance y qué NO se revisó (limitaciones)",
                      border_style="#24465c")
            )
        next_steps = []
        if data.get("id"):
            next_steps.append(
                f"- Reabrir este expediente: sentinelforge project-report {data['id']} --format pretty"
            )
        if flagged:
            sample = safe_text(flagged[0]["relative_path"])
            target_hint = (
                f"{safe_text(report['project_label'])}/{sample}"
                if report["input_kind"] == "directory"
                else sample
            )
            next_steps.append(
                f"- Para corroboración, trazado e investigador IA sobre un archivo concreto: "
                f"sentinelforge scan {target_hint} --format pretty"
            )
        if next_steps:
            term.print(
                Panel(Group(*(Text(s) for s in next_steps)), title="Siguientes pasos",
                      border_style="#24465c")
            )
    elif isinstance(data, dict) and (data.get("report_type") == "llm_status" or
            (data.get("report_type") == "llm_run" and data.get("prompt_id") == "context-question.v1")):
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        rows.add_row("Proveedor", safe_text(data["provider"]) + " / " + safe_text(data["model"]))
        if data["report_type"] == "llm_status":
            rows.add_row("Clave", {None: "No requiere", True: "Presente", False: "Falta"}[data["key_configured"]])
            rows.add_row("Estado", {
                "llm_external_disabled": "Acceso externo desactivado",
                "llm_api_key_missing": "Falta configurar la clave",
                None: "Configurado. Requiere --allow-external." if data["external"] else "Listo para uso local",
            }[data["blocked_reason"]])
            title = "Configuración LLM · sin conexión al proveedor"
        else:
            suggestion = data["output"]
            rows.add_row("Pregunta", Text(safe_text(suggestion["question"])))
            rows.add_row("Motivo", Text(safe_text(suggestion["reason"])))
            rows.add_row("Ejecución", f"{data['elapsed_ms']} ms · {data['attempts']} intento(s)")
            if data["usage"] and data["usage"]["total_tokens"] is not None:
                rows.add_row("Tokens", str(data["usage"]["total_tokens"]))
            title = "Demo sintética · propuesta sin verificar"
        term.print(Panel(rows, title=title, border_style="cyan"))
    elif isinstance(data, dict) and data.get("report_type") == "premise_verification":
        forms = {"literal": "Texto literal directo", "call_result": "Resultado de otra llamada",
                 "conditional_assignment": "Asignación condicional previa",
                 "compound_expression": "Operación binaria directa", "unknown": "Sin determinar"}
        labels = {"supported": "Respaldada", "contradicted": "Contradicha", "inconclusive": "Inconclusa"}
        origins = {"proposal": "propuesta v2", "explicit_check": "prueba elegida para v1",
                   "unspecified": "sin premisa en v1"}
        observed = data["observation"]
        place = observed["location"]
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        rows.add_row("Premisa", forms[data["premise"]] + " · " + origins[data["premise_source"]])
        rows.add_row("Fuente", forms[observed["form"]] +
                     f" · línea {place['line']}, columna {place['column']}")
        rows.add_row("Resultado", labels[data["result"]])
        rows.add_row("Alcance", "Solo sintaxis del argumento. El riesgo sigue sin verificar.")
        term.print(Panel(rows, title="Verificador independiente · ejemplo sintético", border_style="cyan"))
    elif isinstance(data, dict) and data.get("report_type") == "investigator_proposal":
        run = data["run"]
        rows = Table.grid(padding=(0, 3))
        rows.add_column(style="dim")
        rows.add_column(overflow="fold")
        rows.add_row("Proveedor", safe_text(run["provider"]) + " / " + safe_text(run["model"]))
        rows.add_row("Recorrido", "Inconcluso · " + data["context"]["reason"])
        if "premise" in run["output"]:
            rows.add_row("Premisa", run["output"]["premise"])
        for label, field in (("Hipótesis", "hypothesis"), ("Falta saber", "missing_context"),
                             ("Pregunta", "question")):
            rows.add_row(label, Text(safe_text(run["output"][field])))
        term.print(Panel(rows, title="Investigador · propuesta sin verificar", border_style="cyan"))
    elif isinstance(data, dict) and data.get("report_type") == "finding_coordination":
        total = len(data["tasks"])
        done = sum(task["stage"] != "pending" for task in data["tasks"])
        summary = Table.grid(padding=(0, 3))
        summary.add_column(style="dim")
        summary.add_column(overflow="fold")
        summary.add_row("Expediente", data["analysis_id"])
        summary.add_row("Revisión", str(data["revision"]))
        summary.add_row("Progreso", f"{done} de {total} alertas procesadas")
        table = Table(box=box.SIMPLE, expand=True)
        for column in ("Línea", "Huella de alerta", "Etapa", "Resultado"):
            table.add_column(column, overflow="fold")
        stages = {"pending": "Pendiente", "source_review": "Patrón", "argument_trace": "Recorrido"}
        outcomes = {"steps_reproduced": "Pasos reproducidos", "inconclusive": "Inconcluso",
                    "not_reproduced": "Sin reproducir"}
        for task in data["tasks"]:
            fingerprint = task["signal_fingerprint"]
            table.add_row(f"{task['line']}:{task['column']}", fingerprint, stages[task["stage"]],
                          data["errors"].get(fingerprint) or outcomes.get(task["outcome"], "-"))
        term.print(Panel(Group(summary, table),
                         title=f"Coordinador de alertas · revisión {data['revision']}",
                         border_style="cyan"))
        if not data["tasks"]:
            term.print("Inspección con error." if data["scan_status"] == "ERROR"
                       else "Sin alertas para coordinar.")
        else:
            term.print(Text(" Consulta el detalle completo con: sentinelforge scan-report "
                            + data["analysis_id"] + " --format pretty", style="dim"))
    elif isinstance(data, dict) and data.get("report_type") == "static_evaluation":
        percent = lambda value: "n/a" if value is None else f"{value:.1%}"
        milliseconds = lambda value: "n/a" if value is None else f"{value:.1f} ms"
        info = Table.grid(padding=(0, 3)); info.add_column(style="dim"); info.add_column(overflow="fold")
        info.add_row("Corpus", f"{data['corpus_id']} · {data['corpus_version']} · {len(data['cases'])} casos")
        info.add_row("Referencias", "Sintéticas · sin auditoría independiente")
        info.add_row("Resultado", {"pass": "Todas las referencias coinciden" if external else "Referencias en alcance coincidentes",
                                   "fail": "Discrepancias en las referencias" if external else "Discrepancias en referencias en alcance",
                                   "error": "Evaluación incompleta por error técnico"}[data["acceptance"]])
        info.add_row("Errores esperados", f"{data['expected_error_matches']} / {data['groups']['input_error']['cases']}")
        info.add_row("Tiempo", f"{data['elapsed_ms'] / 1000:.2f} s · p50 {milliseconds(data['case_latency_p50_ms'])} · p95 {milliseconds(data['case_latency_p95_ms'])}")
        info.add_row("Huella corpus", data["corpus_sha256"])
        term.print(Panel(info, title="Evaluación local · patrones y recorridos", border_style="cyan"))
        table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan")
        for column in ("Grupo", "Casos*", "TP / FP / TN / FN", "Precisión", "Recall"):
            table.add_column(column)
        labels = {"in_scope": "En alcance", "boundary": "Fronteras", "all": "Total"}
        for group, label in labels.items():
            metrics = data["groups"][group]; detection = metrics["detection"]
            table.add_row(label, str(metrics["eligible_detection_cases"]),
                          " / ".join(str(detection[key]) for key in ("true_positives", "false_positives", "true_negatives", "false_negatives")),
                          percent(detection["precision"]), percent(detection["recall"]))
        term.print(Panel(table, title="Detección por caso", border_style="#24465c"))
        term.print(Text(" * Casos elegibles: errores de entrada y fallos del detector se cuentan aparte.", style="dim"))
        trace_table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan")
        for column in ("Grupo", "Trazados", "Cobertura", "Origen*", "Acuerdo", "Inconc."):
            trace_table.add_column(column)
        for group, label in labels.items():
            tracing = data["groups"][group]["tracing"]
            trace_table.add_row(label, f"{tracing['traced']} / {tracing['expected']}", percent(tracing["coverage"]),
                                percent(tracing["origin_accuracy_when_traced"]), percent(tracing["reference_agreement_end_to_end"]),
                                str(tracing["inconclusive"]))
        term.print(Panel(trace_table, title="Trazado contra referencias", border_style="#24465c"))
        term.print(Text(" * Origen se mide solo entre trazados; acuerdo total incluye lo no trazado.", style="dim"))
        differences = [case for case in data["cases"] if not case["reference_match"]]
        if differences:
            details = Table(box=box.SIMPLE, expand=True)
            details.add_column("Caso"); details.add_column("Grupo"); details.add_column("Resultado")
            for case in differences:
                details.add_row(safe_text(case["id"]), case["scope"], safe_text(case["error_code"] or
                                ("Señal no detectada" if case["targets"] and not case["observed_signals"] else "Referencia no reproducida")))
            term.print(Panel(details, title="Discrepancias visibles", border_style="yellow"))
        term.print(Text(" Corpus de desarrollo pequeño. No es una medida de seguridad ni de explotabilidad.", style="dim"))
    elif isinstance(data, dict) and data.get("report_type") in {"local_scan_case", "local_python_scan"}:
        report = data.get("report", data)
        source = report["source"]
        signals = report["signals"]
        state = data["status"]
        style = "red" if state == "ERROR" else "yellow" if signals else "cyan"
        if state == "ERROR":
            state_detail = "ERROR (inspección interrumpida por fallo técnico)"
        elif signals:
            state_detail = f"{state} ({len(signals)} señal(es) detectada(s); pendiente de revisión)"
        else:
            state_detail = "COMPLETED (sin coincidencias en esta regla; no garantiza seguridad)"
        statuses, completed = _signal_progress(data)
        info = Table.grid(padding=(0, 3))
        info.add_column(style="dim")
        info.add_column(overflow="fold")
        info.add_row("Archivo", safe_text(source["relative_path"]) if source else "Entrada rechazada")
        info.add_row("Estado", Text(state_detail, style=style))
        info.add_row(
            "Motor",
            f"{report['detector']} v{report['detector_version']} · Python {report['python_version']}",
        )
        info.add_row(
            "Reglas evaluadas",
            ", ".join(report["rules"])
            + " (shell=True literal en subprocess.run/Popen/call/check_call/check_output)",
        )
        info.add_row("Modo", "Solo lectura AST · sin ejecución de código · sin envío a LLM")
        info.add_row(
            "Señales",
            f"{len(signals)} sin verificar" if signals else "0 coincidencias en SF-PY-001",
        )
        if data.get("report_type") == "local_scan_case" and signals:
            q_status = (
                "Pendiente"
                if data.get("question") and data["question"]["status"] == "pending"
                else "Recibido (sin verificar)"
            )
            info.add_row(
                "Progreso",
                f"Comprobación por alerta: {completed}/{len(signals)} · Contexto humano: {q_status}",
            )
        if source:
            pct = source["size_bytes"] / 65536 * 100
            info.add_row("Tamaño", f"{source['size_bytes']:,} bytes / 65,536 máximo ({pct:.1f}%)")
            info.add_row("SHA-256", source["sha256"])
        if data.get("id"):
            info.add_row("Expediente", data["id"])
            info.add_row("Revisión", str(data["revision"]))
        term.print(
            Panel(info, title="Informe de inspección · qué se revisó", border_style=style, padding=(1, 2))
        )
        if signals:
            items = []
            for idx, signal in enumerate(signals, start=1):
                progress = statuses.get(signal["fingerprint"], "Pendiente")
                loc = f"línea {signal['line']}:{signal['column']} -> {signal['end_line']}:{signal['end_column']}"
                header = Text(f"[{idx}] {signal['rule_id']} · {signal['call']} · {loc}", style="bold")
                meta = Text(
                    f"    Huella: {signal['fingerprint'][:12]} · Comprobación: {progress} · Riesgo: sin verificar",
                    style="cyan" if progress == "Pasos reproducidos" else "yellow",
                )
                detail = Text("    Detalle: " + safe_text(signal["message"]), style="dim")
                items.extend([header, meta, detail])
                if idx < len(signals):
                    items.append(Text(""))
            term.print(
                Panel(Group(*items), title="Hallazgos observados · riesgo sin verificar", border_style="yellow")
            )
        elif state != "ERROR":
            empty_lines = [
                Text("Se revisó el AST de este archivo buscando shell=True literal en llamadas reconocidas a subprocess."),
                Text("No se encontraron coincidencias para SF-PY-001.", style="bold cyan"),
                Text("Esto NO revisa dependencias, secretos, otros archivos ni garantiza seguridad general.", style="dim"),
            ]
            term.print(Panel(Group(*empty_lines), title="Sin coincidencias en SF-PY-001", border_style="cyan"))
        if data.get("finding_results"):
            finding_results = data["finding_results"]
            for signal in signals:
                evidence = finding_results.get(signal["fingerprint"])
                if not evidence:
                    continue
                decision = evidence["review"]["decisions"][0]
                prefix = f"Línea {signal['line']}:{signal['column']} ({signal['fingerprint'][:12]})"
                if evidence.get("investigation"):
                    for trace in evidence["investigation"]["traces"]:
                        _render_trace_tree(term, trace, prefix=prefix)
                else:
                    row = Table.grid(padding=(0, 3))
                    row.add_column(style="dim")
                    row.add_column(overflow="fold")
                    row.add_row("Corroboración", _REVIEW_LABELS[decision["result"]])
                    row.add_row("Motivo", decision["reason"])
                    term.print(Panel(row, title=f"Evidencia por alerta · {prefix}", border_style="cyan"))
            term.print(
                Text(" Evidencia guardada por alerta. El riesgo sigue sin verificar.", style="dim")
            )
        if data.get("source_review"):
            review = data["source_review"]
            checked = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan", expand=True)
            for column in ("Señal", "Corroboración", "Motivo"):
                checked.add_column(column, overflow="fold")
            for decision in review["decisions"]:
                checked.add_row(decision["signal_fingerprint"][:12], _REVIEW_LABELS[decision["result"]],
                                decision["reason"])
            term.print(Panel(checked, title="Fuente original · hash coincidente", border_style="cyan"))
            term.print(Text(" Solo patrón estático. Riesgo y declaraciones humanas sin verificar.", style="dim"))
        if data.get("argument_investigation"):
            investigation = data["argument_investigation"]
            for trace in investigation["traces"]:
                _render_trace_tree(term, trace)
            term.print(Text(" Una función, asignaciones simples. No demuestra entrada externa ni explotabilidad.",
                            style="dim"))
        if data.get("agent_assessments"):
            assessments = data["agent_assessments"]
            for signal in signals:
                assessment = assessments.get(signal["fingerprint"])
                if not assessment:
                    continue
                proposal = assessment["proposal"]
                run = proposal["run"]
                out = run["output"]
                rows = Table.grid(padding=(0, 3))
                rows.add_column(style="dim")
                rows.add_column(overflow="fold")
                rows.add_row(
                    "Alerta",
                    f"Línea {signal['line']}:{signal['column']} ({signal['fingerprint'][:12]})",
                )
                usage = run.get("usage")
                tok = (
                    f" · {usage['total_tokens']} tokens"
                    if usage and usage.get("total_tokens") is not None
                    else ""
                )
                rows.add_row(
                    "Proveedor",
                    f"{safe_text(run['provider'])} / {safe_text(run['model'])} · "
                    f"{run['elapsed_ms']} ms{tok}",
                )
                rows.add_row(
                    "Contexto enviado",
                    f"Solo categorías cerradas ({proposal['context']['reason']}) · sin código fuente",
                )
                rows.add_row("Premisa", _PREMISE_FORMS[out["premise"]])
                rows.add_row("Hipótesis", Text(safe_text(out["hypothesis"])))
                rows.add_row("Falta saber", Text(safe_text(out["missing_context"])))
                rows.add_row("Pregunta", Text(safe_text(out["question"])))
                ver = assessment.get("verification")
                if ver:
                    obs = ver["observation"]
                    place = obs["location"]
                    rows.add_row(
                        "Verificador AST",
                        f"{_VERIFICATION_RESULTS[ver['result']]} · observado: "
                        f"{_PREMISE_FORMS[obs['form']]} (línea {place['line']}:{place['column']}) "
                        "· riesgo sin verificar",
                    )
                else:
                    rows.add_row(
                        "Verificador AST",
                        "Pendiente de verificación local (usa scan-verify-agent)",
                    )
                term.print(
                    Panel(rows, title="Agente IA · propuesta sin verificar", border_style="#8270c4")
                )
        for error in report["errors"]:
            term.print(Panel(Text(error["code"] + "\n" + error["message"]), border_style="red"))
        if data.get("question"):
            question = data["question"]
            texts = [Text(safe_text(question["prompt"])), Text("Estado: " + question["status"], style="dim")]
            for statement in data["human_statements"]:
                texts.extend([Text(safe_text(statement["text"])),
                              Text(safe_text(statement["actor"] + " · " + statement["role"]) +
                                   " · unverified", style="dim")])
            term.print(Panel(Group(*texts), title="Contexto humano", border_style="#8270c4"))
        if report.get("limitations"):
            limits = [Text("- " + safe_text(item)) for item in report["limitations"]]
            term.print(
                Panel(Group(*limits), title="Alcance y qué NO se revisó (limitaciones)", border_style="#24465c")
            )
        next_steps = []
        if data.get("report_type") == "local_scan_case" and data.get("id"):
            if signals and completed < len(signals) and source:
                next_steps.append(
                    f"- Corroborar y rastrear alertas: sentinelforge scan-coordinator "
                    f"{data['id']} {safe_text(source['relative_path'])} --format pretty"
                )
            assessments = data.get("agent_assessments") or {}
            finding_results = data.get("finding_results") or {}
            legacy_inv = data.get("argument_investigation")
            eligible_uninvestigated = []
            unverified_agent = []
            for idx, signal in enumerate(signals):
                fp = signal["fingerprint"]
                saved = finding_results.get(fp)
                trace = (
                    saved["investigation"]["traces"][0]
                    if saved and saved.get("investigation")
                    else (legacy_inv["traces"][idx] if legacy_inv else None)
                )
                if (
                    trace
                    and trace["verification"]["result"] == "inconclusive"
                    and trace["hypothesis"]["reason"] in _AGENT_ELIGIBLE_REASONS
                    and fp not in assessments
                ):
                    eligible_uninvestigated.append(fp)
                if fp in assessments and assessments[fp].get("verification") is None:
                    unverified_agent.append(fp)
            if eligible_uninvestigated:
                next_steps.append(
                    f"- Consultar agente IA (local mock o --provider gemini --allow-external): "
                    f"sentinelforge scan-investigate {data['id']} --signal {eligible_uninvestigated[0]} "
                    "--provider mock --format pretty"
                )
            if unverified_agent and source:
                next_steps.append(
                    f"- Verificar premisa del agente contra AST local: "
                    f"sentinelforge scan-verify-agent {data['id']} {safe_text(source['relative_path'])} "
                    f"--signal {unverified_agent[0]} --format pretty"
                )
            if data.get("question") and data["question"]["status"] == "pending":
                next_steps.append(
                    f"- Registrar contexto humano desde la web (#case/{data['id']}) o con scan-answer"
                )
            next_steps.append(
                f"- Reabrir este expediente: sentinelforge scan-report {data['id']} --format pretty"
            )
        elif source and state != "ERROR":
            next_steps.append(
                "- Este análisis fue efímero (no se guardó). Usa 'sentinelforge scan "
                + safe_text(source["relative_path"])
                + "' para guardar expediente."
            )
            next_steps.append(
                "- Agente IA en ejemplos sintéticos: "
                "sentinelforge investigate-example call-result --format pretty"
            )
        if not next_steps:
            next_steps.append(
                "- Agente IA (ejemplos sintéticos, sin subir tu código): "
                "sentinelforge investigate-example call-result --format pretty"
            )
        term.print(Panel(Group(*(Text(step) for step in next_steps)), title="Siguientes pasos",
                         border_style="#24465c"))
    else:
        term.print(Panel(Text(safe_text(json.dumps(data, ensure_ascii=False, indent=2))),
                         title="Contrato / datos de demostración" if "is_demo" in str(data)
                         else "Resultado", border_style="#24465c"))
    term.print(Text("\n JSON para automatización: --format json", style="dim"))
