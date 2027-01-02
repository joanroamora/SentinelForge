# ADR 0031 — Rulepacks declarativos actualizables, 5 familias AST Python, secretos redactados y Dockerfile

- **Estado:** Aceptado
- **Fecha:** 2027-01-02
- **Rama:** `feature/rulepacks-and-detectors`

## Contexto

Tras habilitar el escaneo seguro de directorios y archivos `.zip` ([ADR 0029](0029-escaneo-proyecto-directorio-y-zip.md)) y la arquitectura base de 10 lenguajes con manifiestos y jerarquía ([ADR 0030](0030-arquitectura-multilenguaje-y-manifiestos.md)), el motor seguía evaluando una única regla (`SF-PY-001` en Python). Además, endurecer la detección frente a nuevas amenazas requiere poder **actualizar reglas** de forma segura sin acoplar cada actualización a un redespliegue completo ni ejecutar código descargado externamente.

## Decisión

1. **Rulepacks estrictamente declarativos y verificables (`rulepack.py` + `data/rulepack_v1.json`):**
   - Ningún *rulepack* contiene código Python ejecutable; son únicamente contratos JSON estrictos (`Contract`, `extra="forbid"`) empaquetados inicialmente en `src/sentinelforge/data/rulepack_v1.json` (`sentinelforge-core@1.0.0`, 16 reglas en 7 familias).
   - Toda carga o instalación valida: esquema Pydantic, unicidad de IDs, huella canónica `pack_sha256`, vocabulario cerrado de `check` y defensa anti-ReDoS sobre patrones regex (longitud acotada, rechazo de cuantificadores anidados, referencias hacia atrás y coincidencias vacías).
   - Almacén local versionado en `.sentinelforge/rulepacks/` (configurable por `SENTINELFORGE_RULEPACK_DIR`) con escritura atómica (`os.replace`) y *rollback* instantáneo (`rules-status`, `rules-verify`, `rules-install`, `rules-rollback`, y lectura de estado vía `GET /v1/rules/status`).
   - Los informes de proyecto registran `rulepack_id`, `rulepack_version` y `rulepack_sha256` e incluyen esa identidad en `scan_fingerprint` para trazabilidad forense reproducible.

2. **Cobertura ampliada sin dependencias externas (`_py_rules_worker.py` + `detectors.py`):**
   - **Python (5 familias AST en proceso aislado `-I -S`):** `SF-PY-001` (`subprocess.*(..., shell=True)`, reutilizando intacto `_scan_worker.py`), `SF-PY-001B` (`os.system`/`os.popen`), `SF-PY-002` (`eval`/`exec`/`__import__`, excluyendo `ast.literal_eval` y métodos como `model.eval()`), `SF-PY-003` (`pickle`/`marshal`/`shelve`/`yaml.load` inseguro), `SF-PY-004` (SQL interpolado/concatenado en `.execute`/`.executemany`/`.raw`), y `SF-PY-005` (`md5`/`sha1` sin `usedforsecurity=False`, `verify=False` en `requests`/`httpx`, `ssl._create_unverified_context`).
   - **Secretos redactados transversales en los 10 lenguajes y `Dockerfile` (`SF-SEC-001`..`SF-SEC-006`):** claves AWS, tokens GitHub, claves Google/Gemini, claves Stripe live, cabeceras PEM de claves privadas y URIs de conexión con contraseña literal. El valor coincidente **nunca** se copia ni se hashea en mensajes, huellas, JSON ni SQLite (`call="secret:<ID>[REDACTED]"`).
   - **`Dockerfile` estático (`SF-DOCKER-001`..`SF-DOCKER-004`):** imagen `FROM` sin tag fijo o `:latest`, ejecución como `USER root`/`0` o ausencia de `USER` no-root en etapa final, `RUN curl|wget ... | sh`, y secretos literales en `ENV`/`ARG` (redactados).

3. **Preservación estricta del motor de evaluación existente:**
   - El escáner individual `local_scan.py` (`DETECTOR_VERSION = "1.8"`, `SF-PY-001`) y los corpus `baseline` (19/19) y `challenge` (13/13) permanecen intactos.

## Consecuencias y tradeoffs

- **A favor:** salta de 1 regla a 16 reglas en 7 familias con cero instalaciones externas, cero fugas de secretos y trazabilidad completa de qué versión de reglas produjo cada expediente.
- **Limitaciones conscientes:**
  - Los otros 9 lenguajes aún ejecutan detección de secretos redactados (no reglas AST sintácticas; eso llegará con el módulo `TreeSitterAnalyzer` previa autorización para instalar `tree-sitter` en `.venv`).
  - La detección de patrones regex puede tener falsos positivos en cadenas sintéticas y falsos negativos ante secretos ofuscados; todas las señales siguen marcadas como `unverified`.
  - No realiza análisis de flujo de datos inter-archivo ni consulta CVEs externos en manifiestos (OSV/SCA queda para la siguiente etapa).
