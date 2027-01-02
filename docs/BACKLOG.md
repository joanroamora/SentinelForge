# Backlog técnico y de producto — SentinelForge AI

Estado base: rama `main` tras PR #10 (`48dc15c`).  
En el **PR consolidado (`feature/project-dir-zip-scan`)** quedan completados:
- **Paso 1:** Escaneo seguro de directorios y archivos `.zip` en memoria + arquitectura base de 10 lenguajes, manifiestos y jerarquía ([ADR 0029](adr/0029-escaneo-proyecto-directorio-y-zip.md), [ADR 0030](adr/0030-arquitectura-multilenguaje-y-manifiestos.md)).
- **Paso 2A completo:** Gestor de *rulepacks* declarativos actualizables con SHA-256, anti-ReDoS y *rollback* atómico + **50 reglas** con AST real en los **10 lenguajes objetivo** (Python AST + Tree-sitter aislado), secretos redactados transversales y reglas `Dockerfile` ([ADR 0031](adr/0031-rulepacks-actualizables-y-reglas-transversales.md), [ADR 0032](adr/0032-motor-ast-multilenguaje-treesitter.md)).

Este documento registra las fases siguientes acordadas para evolucionar el motor hacia un piloto comercial auditable, respetando el método iterativo de `AGENTS.md` (una fase a la vez, con pruebas, documentación y ADR).

---

## Paso 2B — SCA de dependencias (CVE/OSV) y feeds firmados de *rulepacks*

**Objetivo:** cruzar las dependencias ya extraídas en `ProjectTopology.manifests` con bases de vulnerabilidades conocidas y habilitar actualizaciones remotas firmadas bajo consentimiento explícito.

- **SCA de dependencias:** cruzar manifiestos/lockfiles con **OSV** (paquete offline actualizable) o **pip-audit** / Trivy en contenedor para detectar CVEs reales *(requiere autorización para herramientas/red externa)*.
- **Feeds remotos firmados:** verificación criptográfica Ed25519 para *rulepacks* descargados con `--allow-external`, manteniendo modo offline por defecto.
- **Corroboración y trazado multi-familia:** extender el verificador independiente y el corpus sintético etiquetado más allá de `SF-PY-001`.

**Criterio de salida:** fixture vulnerable conocida + fixture segura + normalización con huellas estables + pruebas de entradas manipuladas/no confiables + ADR.

---

## Paso 3 — Exportación SARIF 2.1.0, modo CI/CD y Monitor multi-pregunta

**Objetivo:** integrar SentinelForge en Pull Requests reales y enriquecer el ciclo Human-in-the-Loop con los agentes IA.

- **Exportación SARIF 2.1.0:** generar reportes estándar compatibles con GitHub Code Scanning, GitLab y VS Code desde expedientes de archivo único y de proyecto, conservando huellas estables y ubicaciones exactas.
- **Modo CI/CD determinista (no interactivo):** políticas explícitas `pass | warn | fail` y códigos de salida previsibles (`0` OK, `1` bloqueo de política, `2` error técnico, `3` ejecución parcial/preguntas pendientes); nunca bloquear esperando `stdin`.
- **Monitor multi-pregunta conectado a agentes:**
  - Admitir preguntas independientes por hallazgo (no solo una pregunta fija para la primera señal).
  - Permitir promover la pregunta sugerida por `FindingInvestigator` a una pregunta formal del Monitor (sin auto-confirmación).
  - Ampliar verificadores independientes a controles compensatorios y evaluar **LangGraph** como orquestador si el subgrafo multi-hallazgo lo justifica.

**Criterio de salida:** validación contra esquema SARIF 2.1.0, pruebas de CI sin TTY con códigos de salida exactos, pruebas de pausa/reanudación multi-hallazgo y ADR.

---

## Paso 4 — Preparación multiusuario, despliegue seguro y evaluación independiente

**Objetivo:** habilitar despliegues fuera de `localhost` y medir cuantitativamente el valor del sistema multiagente sobre repositorios reales.

- **Persistencia y migraciones de producción:** soporte PostgreSQL con migraciones explícitas y pruebas de paridad frente a SQLite local.
- **Seguridad de API expuesta:** autenticación, autorización por análisis/proyecto, cuotas por usuario, retención/limpieza automática de artefactos y aislamiento de workers en contenedores con límites duros de CPU/memoria.
- **Evaluación empírica independiente:** conjunto reservado de casos revisados externamente (*ablation tests*: detector solo vs. + verificador vs. + agente IA + Monitor) midiendo TP/FP/TN/FN, tasa de inconclusos, latencia y costo por alerta.

**Criterio de salida:** threat model actualizado, pruebas de aislamiento y autorización, migraciones reproducibles y reporte de métricas sin afirmar cobertura total.
