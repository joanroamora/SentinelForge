# ADR 0034 — Exportación estándar SARIF 2.1.0 y modo CI/CD no interactivo con compuertas de política

- **Estado:** Aceptado
- **Fecha:** 2027-01-02
- **Rama:** `feature/sarif-and-ci-mode`

## Contexto

Con el escaneo políglota de proyectos (10 lenguajes AST, secretos redactados, `Dockerfile` y SCA offline de dependencias OSV/CVE en [ADR 0029](0029-escaneo-proyecto-directorio-y-zip.md)–[ADR 0033](0033-sca-dependencias-y-paquetes-osv-actualizables.md)), el siguiente requisito de producto y de `AGENTS.md` es integrarse en flujos reales de **CI/CD y Pull Requests** sin esperar nunca entrada interactiva y emitiendo un formato interoperable estándar.

## Decisión

1. **Exportador OASIS SARIF 2.1.0 (`sarif.py`):**
   - Genera documentos conformes a SARIF 2.1.0 (`$schema`, `version = "2.1.0"`, `runs`) tanto desde expedientes de proyecto (`proj-...`, combinando alertas AST, secretos redactados, `Dockerfile` y hallazgos SCA/CVE) como desde expedientes de archivo único (`scan-...`).
   - Cada regla publicada en `tool.driver.rules` incluye etiquetas CWE (`external/cwe/cwe-*`) y puntaje `security-severity` compatibles con **GitHub Code Scanning**; cada resultado conserva su `partialFingerprints.primaryLocationLineHash` determinista y `verification_status: "unverified"`.
   - Los errores técnicos se emiten por separado en `invocations[0].toolExecutionNotifications`, manteniendo la separación estricta entre fallo técnico y alerta de seguridad.
   - Nunca incluye fragmentos de código fuente ni valores de secretos en SARIF.
   - Disponible vía CLI (`export-sarif ANALYSIS_ID [--out FILE]`), HTTP (`GET /v1/project-scans/{id}/sarif` y `GET /v1/local-scans/{id}/sarif` con `application/sarif+json`) y botones `↓ SARIF` en la interfaz web.

2. **Compuerta CI/CD determinista y estrictamente no interactiva (`ci_gate.py` + `ci-scan`):**
   - Comando `sentinelforge ci-scan [TARGET] [--zip] [--policy fail|warn|pass] [--fail-on critical|high|warning|info|none] [--strict-partial] [--sarif-out FILE] [--save/--no-save]`.
   - Códigos de salida previsibles para pipelines automatizados:
     - `0`: `PASS` (o `WARN` bajo política no bloqueante).
     - `1`: `FAIL` (se superó el umbral de severidad configurado bajo `--policy fail`).
     - `2`: `ERROR` (fallo técnico o de entrada).
     - `3`: `PARTIAL` (escaneo incompleto bajo `--strict-partial` sin fallo de política previo).
   - Nunca espera `stdin`; señala explícitamente `pending_review: true` cuando existen hallazgos sin verificar.

3. **Workflow de GitHub Actions (`sentinelforge-scan.yml`):**
   - Ejecuta `sentinelforge ci-scan src --policy warn --fail-on high --sarif-out sentinelforge.sarif --no-save` en Pull Requests sobre `main`/`dev`, publica el archivo `.sarif` como artefacto descargable y lo sube a GitHub Code Scanning (`upload-sarif`, con degradación controlada si el repositorio no tiene Code Scanning activo).

## Consecuencias y tradeoffs

- **A favor:** SentinelForge ahora opera de forma nativa dentro de GitHub/GitLab/VS Code con códigos de salida previsibles y sin acoplarse a un único proveedor de CI.
- **Limitaciones conscientes:**
  - Las alertas subidas por SARIF siguen siendo observaciones estáticas `unverified`; el flujo de preguntas humanas del Monitor multi-hallazgo conectado a agentes queda como siguiente paso del [backlog](../BACKLOG.md).
  - La escritura de archivos `--sarif-out` restringe la ruta al directorio de trabajo autorizado (sin *path traversal* ni *symlinks*) y solo admite extensiones `.sarif` o `.json`.
