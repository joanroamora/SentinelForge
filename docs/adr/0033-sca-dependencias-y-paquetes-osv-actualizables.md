# ADR 0033 — SCA offline-first de dependencias (CVE/OSV) y paquetes de avisos actualizables

- **Estado:** Aceptado
- **Fecha:** 2027-01-02
- **Rama:** `feature/sca-advisory-engine`

## Contexto

Con el PR #11 (`b33c1f4`), SentinelForge ya analiza código fuente en los 10 lenguajes objetivo mediante AST aislado (Python AST + Tree-sitter), secretos redactados y `Dockerfile`, además de inventariar manifiestos de dependencias. Sin embargo, en proyectos reales gran parte del riesgo proviene de vulnerabilidades conocidas (CVE / GHSA / OSV) en librerías de terceros declaradas en manifiestos y *lockfiles*.

## Decisión

1. **Extracción segura de versiones en 8 ecosistemas (`sca.py`):**
   - Extiende la lectura de manifiestos y *lockfiles* (acotada a 256 KiB por archivo y 500 dependencias por proyecto) para extraer versiones declaradas en `PyPI` (`pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`), `npm` (`package.json`, `package-lock.json`), `Go` (`go.mod`), `Maven` (`pom.xml` con resolución de `<properties>`, `build.gradle*`), `NuGet` (`*.csproj`, `packages.config`), `Packagist` (`composer.json`, `composer.lock`), `RubyGems` (`Gemfile`, `Gemfile.lock`) y `crates.io` (`Cargo.toml`, `Cargo.lock`).
   - Rechaza cualquier XML con `<!DOCTYPE` o `<!ENTITY` antes de parsear (defensa explícita anti-XXE / *Billion Laughs*) y nunca ejecuta scripts de instalación.
   - Distingue honestamente entre coincidencia de versión fijada (`exact_version_match`) y límite inferior vulnerable en un rango abierto (`range_lower_bound_vulnerable`); las dependencias sin versión no generan alertas ficticias y se contabilizan aparte en `dependencies_unversioned`.

2. **Paquete declarativo de avisos OSV/CVE actualizable (`advisory_pack.py` + `data/advisory_pack_v1.json`):**
   - Se empaqueta un snapshot offline sellado por SHA-256 canónico (`sentinelforge-osv-core@1.0.0`, 46 avisos CVE/GHSA de alto impacto en los 8 ecosistemas) con soporte opcional de firma de autenticidad `HMAC-SHA256` (`SENTINELFORGE_PACK_SIGNING_KEY` / `SENTINELFORGE_REQUIRE_SIGNED_PACKS`).
   - Almacén local versionado en `.sentinelforge/advisories/` (`SENTINELFORGE_ADVISORY_DIR`) con escritura atómica (`os.replace`) y *rollback* instantáneo (`advisories-status`, `advisories-verify`, `advisories-install`, `advisories-rollback`, más lectura vía `GET /v1/advisories/status`).
   - Sincronización opcional contra `api.osv.dev` mediante `advisories-sync <dir> --allow-external`: falla cerrado sin consentimiento explícito y transmite únicamente coordenadas `(ecosistema, paquete, versión)`, jamás código fuente, rutas locales ni secretos.

3. **Trazabilidad forense en `ProjectScanReport` (`schema_version = "1.2"`):**
   - Registra `advisory_pack_id`, `advisory_pack_version`, `advisory_pack_sha256`, `dependencies_evaluated`, `dependencies_unversioned` y `dependency_findings` (incluyendo la identidad del paquete de avisos dentro de `scan_fingerprint` para reproducibilidad histórica sin romper registros SQLite anteriores `1.0`/`1.1`).
   - Si un proyecto presenta hallazgos SCA aun con cero alertas de código, su estado pasa a `PARTIAL` (requiere revisión) y todas las coincidencias permanecen como `unverified` (no prueban alcanzabilidad en tiempo de ejecución).

## Consecuencias y tradeoffs

- **A favor:** completa la cobertura estática de escaneo (código AST en 10 lenguajes + secretos redactados + `Dockerfile` + CVEs en dependencias) con **cero dependencias nuevas** y operación 100 % offline por defecto.
- **Limitaciones conscientes:**
  - El snapshot integrado cubre avisos de alto impacto y requiere `advisories-install` o `advisories-sync --allow-external` para incorporar vulnerabilidades recién publicadas.
  - No analiza alcanzabilidad en ejecución (*reachability analysis*) ni descubre dependencias transitivas ausentes en un *lockfile*.
  - La firma integrada usa clave compartida `HMAC-SHA256` (stdlib); firmas asimétricas Ed25519 para distribución pública quedan en backlog.
