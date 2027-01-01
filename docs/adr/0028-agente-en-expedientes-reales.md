# ADR 0028 — Agente investigador y verificador independiente en expedientes reales

- **Estado:** implementado localmente
- **Fecha:** 2027-01-01

## Problema

Hasta el [ADR 0026](0026-verificador-de-premisas.md), `FindingInvestigator` y `VerificationAgent` solo operaban sobre los cuatro ejemplos sintéticos empaquetados (`investigate-example` / `verify-example`). Al analizar un archivo Python real en CLI o web cuyo trazado de argumento quedaba `inconclusive`, no existía una vía controlada para pedir una hipótesis/pregunta de contexto al agente IA ni para verificar su premisa contra el AST local y conservar el rastro auditable en el expediente.

## Decisión

Conectar ambos agentes sobre el mismo `AnalysisService` compartido por CLI, API HTTP y web, manteniendo separación estricta de roles, minimización de datos y autorización explícita por llamada:

1. **Contrato `ScanCase` 1.4 (`src/sentinelforge/case_agent.py` y `scan_case.py`):**
   - Se añade `agent_assessments: dict[str, AgentFindingAssessment]` sin migración SQLite (conserva esquema 7 y serialización intacta de 1.0 a 1.3).
   - Cada `AgentFindingAssessment` agrupa la propuesta `InvestigatorReport` v2 (`verification_status="unverified"`) y una `VerificationReport` opcional cuya huella `proposal_sha256` y ubicación deben coincidir con la señal real y su `TraceContext`.
   - El expediente permanece `PARTIAL`, `trace_result` permanece `inconclusive` y `risk_status` permanece `unverified`. Ningún LLM promueve ni rebaja hallazgos.
2. **Privacidad y consentimiento explícito:**
   - `investigate_case_finding` **no acepta bytes de código fuente**: lee el expediente de SQLite y extrae únicamente `TraceContext` (vocabulario cerrado: motivo de parada y tipos de paso). Jamás envía código, nombres de archivo, identificadores, huellas ni declaraciones humanas.
   - `mock` funciona local y sin red por defecto. Seleccionar `gemini` exige interruptor local en `.env` (`SENTINELFORGE_EXTERNAL_LLM_ENABLED=true`), `GEMINI_API_KEY` y consentimiento explícito por invocación (`--allow-external` en CLI o casilla obligatoria en la web con `allow_external: true` booleano estricto).
   - Repetir la investigación con el mismo proveedor es idempotente (evita doble consumo de cuota). Cambiar de proveedor crea una nueva revisión inmutable y limpia la verificación previa para exigir nueva comprobación.
3. **Verificación independiente sin conexión:**
   - `verify_case_finding_proposal` exige reingresar los bytes originales del `.py` (comprobando `SHA-256`), ejecuta `VerificationAgent` en el proceso AST aislado (`_premise_worker.py`, `-I -S`, sin ejecución de código) y registra el resultado (`supported`, `contradicted` o `inconclusive`) como nueva revisión inmutable y evento append-only (`local_finding_agent_verified`).
   - Se refinó `_premise_worker.py` para admitir opciones nominales adicionales como `check=False` junto a `shell=True` en archivos reales, manteniendo el rechazo (`unknown`) ante `*args`, `**kwargs` o reasignación del parámetro `args=`.
4. **Superficie unificada (API, CLI y Web):**
   - API: `GET /v1/llm/status`, `POST /v1/local-scans/{id}/agent/{fingerprint}/investigate` (mismo origen y límite de concurrencia) y `PUT /v1/local-scans/{id}/agent/{fingerprint}/verify` (streaming 64 KiB, `application/octet-stream`, mismo origen).
   - CLI: `scan-investigate ID --signal HUELLA [--provider mock|gemini] [--allow-external]` y `scan-verify-agent ID ARCHIVO --signal HUELLA`, con visualización clara en `scan-report --format pretty`.
   - Web: tarjeta bilingüe (`ES`/`EN`) **Agente IA de contexto y verificador independiente** (`#case-agent`), visible solo cuando existe al menos una alerta inconclusa admitida o una evaluación guardada, con estado del proveedor y casilla de consentimiento obligatoria para Gemini.

## Límites y nota académica

- Solo aplica a alertas cuyo recorrido quedó `inconclusive` por alguno de los cuatro motivos del vocabulario cerrado (`callee_not_followed`, `control_flow_or_opaque_statement`, `expression_out_of_scope`, `function_out_of_scope`).
- La verificación comprueba únicamente la forma sintáctica del argumento (`argument_syntax_only`); no demuestra entrada controlada por atacante ni explotabilidad.
- Las sugerencias del LLM siguen siendo hipótesis no confiables; el texto libre puede incluir sesgos incluso cuando la premisa estructurada es `unknown`.
- **Nota académica.** El paso de *sandbox sintético* a *expedientes reales* se logra mediante un *límite de minimización por contrato* (`TraceContext`): el adaptador de investigación ni siquiera recibe los bytes del archivo, de modo que una fuga accidental de código hacia un proveedor externo queda impedida por diseño estructural y no solo por instrucciones en el prompt.
