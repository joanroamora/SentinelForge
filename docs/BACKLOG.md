# Backlog técnico y de producto — SentinelForge AI

Estado base: rama `main` tras PR #11 (`b33c1f4`).  
Completado hasta aquí:
- **Paso 1:** Escaneo seguro de directorios y archivos `.zip` en memoria + arquitectura base de 10 lenguajes, manifiestos y jerarquía ([ADR 0029](adr/0029-escaneo-proyecto-directorio-y-zip.md), [ADR 0030](adr/0030-arquitectura-multilenguaje-y-manifiestos.md)).
- **Paso 2A:** Gestor de *rulepacks* declarativos actualizables con SHA-256, anti-ReDoS y *rollback* atómico + **50 reglas** con AST real en los **10 lenguajes objetivo** (Python AST + Tree-sitter aislado), secretos redactados transversales y reglas `Dockerfile` ([ADR 0031](adr/0031-rulepacks-actualizables-y-reglas-transversales.md), [ADR 0032](adr/0032-motor-ast-multilenguaje-treesitter.md)).
- **Paso 2B (PR #12 · `feature/sca-advisory-engine`):** Motor **SCA offline-first** de dependencias (CVE/OSV) sobre manifiestos y *lockfiles* en 8 ecosistemas, paquete declarativo de avisos actualizable con SHA-256 + firma HMAC-SHA256 opcional + *rollback* atómico, y sincronización explícita `advisories-sync --allow-external` ([ADR 0033](adr/0033-sca-dependencias-y-paquetes-osv-actualizables.md)).
- **Paso 3A (`feature/sarif-and-ci-mode`):** Exportación estándar **SARIF 2.1.0** (`export-sarif`, `GET /v1/.../sarif`, botones `↓ SARIF` en web), compuerta **CI/CD no interactiva** (`ci-scan` con `--policy fail|warn|pass`, `--fail-on`, `--strict-partial` y códigos `0/1/2/3`) y workflow de GitHub Actions ([ADR 0034](adr/0034-exportacion-sarif-y-modo-ci-determinista.md)).

Este documento registra las fases siguientes acordadas para evolucionar el motor hacia un piloto comercial auditable, respetando el método iterativo de `AGENTS.md` (una fase a la vez, con pruebas, documentación y ADR).

---

## Paso 2C (mejoras opcionales de verificación y distribución)

- **Firmas asimétricas Ed25519** para distribución pública de *rulepacks* y paquetes OSV (complementando el soporte HMAC-SHA256 actual).
- **Corroboración y trazado multi-familia:** extender el verificador independiente y el corpus sintético etiquetado más allá de `SF-PY-001`.

**Criterio de salida:** fixture vulnerable conocida + fixture segura + normalización con huellas estables + pruebas de entradas manipuladas/no confiables + ADR.

---

## Paso 3B — Monitor multi-pregunta conectado a agentes y orquestación

**Objetivo:** enriquecer el ciclo Human-in-the-Loop multi-hallazgo y conectar las preguntas propuestas por agentes al Monitor persistente.

- ~~Exportación SARIF 2.1.0 y modo CI/CD determinista (no interactivo)~~ *(completado en ADR 0034)*.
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
