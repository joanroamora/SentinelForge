# ADR 0032 — Motor AST multilenguaje aislado con Tree-sitter para los 10 lenguajes objetivo

- **Estado:** Aceptado
- **Fecha:** 2027-01-02
- **Rama:** `feature/project-dir-zip-scan` (consolidada)

## Contexto

En el [ADR 0030](0030-arquitectura-multilenguaje-y-manifiestos.md) se definió el protocolo `LanguageAnalyzer` y el registro `AnalyzerRegistry` para los 10 lenguajes más usados del mercado, y en el [ADR 0031](0031-rulepacks-actualizables-y-reglas-transversales.md) se añadió el gestor de *rulepacks* declarativos junto con 5 familias AST para Python, secretos redactados transversales y reglas `Dockerfile`. Faltaba activar análisis sintáctico real (AST) sobre los **9 lenguajes restantes** (`JavaScript`, `TypeScript`/`.tsx`, `Go`, `Java`, `C#`, `PHP`, `Ruby`, `Rust` y `C/C++`) sin ejecutar código de terceros ni caer en falsos positivos por comentarios o cadenas literales.

## Decisión

1. **Dependencias oficiales con *wheels* binarios precompilados (`pyproject.toml`):**
   - Se añaden `tree-sitter` y las 10 gramáticas oficiales (`tree-sitter-javascript`, `tree-sitter-typescript`, `tree-sitter-go`, `tree-sitter-java`, `tree-sitter-c-sharp`, `tree-sitter-php`, `tree-sitter-ruby`, `tree-sitter-rust`, `tree-sitter-cpp`, `tree-sitter-c`), todas con *wheels* precompilados (`abi3` / `cp311` / `cp314`) verificados para Windows y Linux en la matriz de CI (Python 3.11 y 3.14).

2. **Worker AST aislado de Tree-sitter (`_ts_rules_worker.py` + `TreeSitterAnalyzer`):**
   - Se invoca mediante subproceso aislado `python -I` (ignora `PYTHON*`, `user-site` y `CWD` en `sys.path`, conservando únicamente el `.venv` del repositorio), con tiempo límite de 5 segundos, tope de 64 KiB de entrada, recorrido iterativo acotado a 40 000 nodos (inmune a `RecursionError`) y máximo 100 señales por archivo.
   - Nunca compila ni ejecuta código analizado y solo devuelve coordenadas y etiquetas canónicas validadas de nuevo contra los bytes originales en el proceso padre.
   - Se conecta limpiamente al `AnalyzerRegistry` mediante `build_registry_for_rulepack(rulepack)`, sin modificar la persistencia SQLite ni el motor de evaluación 1.8 (`local_scan.py`).

3. **Expansión del Rulepack integrado a `sentinelforge-core@1.1.0` (50 reglas en 8 familias):**
   - Añade `kind="treesitter_ast"`, la familia `F6_XSS_AND_MEMORY` (DOM XSS en JS/TS, `unsafe` en Rust y APIs sin límite de buffer en C/C++) y 34 reglas AST declarativas sobre los 9 lenguajes restantes, alcanzando **50 reglas verificadas por SHA-256** que cubren los **10 lenguajes objetivo**, secretos redactados transversales y `Dockerfile`.
   - Toda regla puede activarse o desactivarse declarativamente mediante un *rulepack* local firmado con SHA-256 y con *rollback* atómico.

## Consecuencias y tradeoffs

- **A favor:** los 10 lenguajes objetivo pasan de inventario/regex a **análisis AST real** (inmune a comentarios y cadenas de texto inocuas), gobernado por un único sistema de *rulepacks* actualizables.
- **Limitaciones conscientes:**
  - El análisis sigue siendo intra-archivo y sintáctico; no realiza flujo de datos inter-archivo (*inter-procedural taint analysis*) ni resuelve alias complejos entre módulos.
  - Los hallazgos siguen clasificándose como `unverified` (señales estáticas que requieren corroboración o contexto humano, nunca prueba automática de explotabilidad).
  - La consulta de vulnerabilidades conocidas (CVE/OSV) sobre las dependencias extraídas de manifiestos queda para el siguiente paso del [backlog](../BACKLOG.md).
