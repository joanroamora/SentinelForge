# Backlog técnico y de producto — SentinelForge AI

Estado base: rama `main` tras PR #10 (`48dc15c`).  
El **Paso 1** (*Escaneo de proyecto / directorio local + ZIP seguro + arquitectura base de 10 lenguajes, manifiestos y jerarquía*) está implementado en la rama `feature/project-dir-zip-scan` ([ADR 0029](adr/0029-escaneo-proyecto-directorio-y-zip.md), [ADR 0030](adr/0030-arquitectura-multilenguaje-y-manifiestos.md)).

Este documento registra los **3 pasos siguientes** acordados para evolucionar el motor desde la arquitectura base hasta un piloto comercial multilenguaje auditable, respetando el método iterativo de `AGENTS.md` (una fase a la vez, con pruebas, documentación y ADR).

---

## Paso 2 — Activar las 5 familias de reglas críticas + parsers AST multilenguaje (Tree-sitter / adaptadores)

**Objetivo:** llenar el registro `AnalyzerRegistry` (ya preparado en `src/sentinelforge/languages.py`) pasando de 1 regla en Python a **5 familias críticas de seguridad** (F1 inyección de comandos, F2 ejecución dinámica, F3 deserialización insegura, F4 inyección SQL por concatenación, F5 secretos/TLS débil + `Dockerfile`) y activar parsers AST reales en los 10 lenguajes.

### Vía 2A — Motor AST multilenguaje con Tree-sitter + reglas propias en `.venv` *(requiere autorización para instalar `tree-sitter` y gramáticas en `.venv`)*
- Ampliar primero `PythonAstAnalyzer` a las 5 familias (`SF-PY-001`..`SF-PY-005`) + analizador estático de `Dockerfile`.
- Implementar `TreeSitterAnalyzer` bajo el protocolo `LanguageAnalyzer` para activar las 5 familias por oleadas:
  - Oleada 1: **JavaScript / TypeScript** + **Go** + **Java**
  - Oleada 2: **C#**, **PHP**, **Ruby**, **Rust**, **C/C++**
- Corpus sintético etiquetado y corroborador independiente por cada familia de regla.

### Vía 2B — Adaptadores SCA/SAST sobre los manifiestos ya detectados *(requiere autorización para instalar en `.venv` o usar contenedor)*
- **SCA de dependencias:** cruzar las dependencias ya extraídas en `ProjectTopology.manifests` con **pip-audit** / OSV (o Trivy en contenedor) para detectar CVEs reales.
- **SAST complementario:** adaptador normalizado para **Bandit** (Python) y, más adelante, **Semgrep** / **Gitleaks**.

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
