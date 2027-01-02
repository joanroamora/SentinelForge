# ADR 0030 — Arquitectura base multilenguaje (10 ecosistemas), manifiestos y jerarquía

- **Estado:** implementado localmente (arquitectura base + Python AST activo)
- **Fecha:** 2027-01-01

## Problema

Tras incorporar el escaneo de directorios y archivos ZIP ([ADR 0029](0029-escaneo-proyecto-directorio-y-zip.md)), el motor seguía acoplado a `.py` y trataba todos los demás archivos como texto irrelevante. Para escalar a los **10 lenguajes más usados del mercado** y soportar múltiples familias de reglas de seguridad sin reescribir la persistencia, la API ni la interfaz web, hacía falta una capa de arquitectura común que comprenda:

1. Qué lenguajes y paquetes componen un proyecto (incluidos monorepos).
2. Qué directorios pertenecen a dependencias/artefactos generados por ecosistema (`node_modules`, `target`, `vendor`, `bin`, `obj`, `__pycache__`, `.venv`).
3. Cómo enchufar analizadores AST por lenguaje (`LanguageAnalyzer`) sin acoplar el motor al lenguaje Python.

## Decisión

1. **Registro de 10 ecosistemas (`src/sentinelforge/languages.py`):**
   - Define `LanguageSpec` para **Python, JavaScript, TypeScript, Java, Go, C#/.NET, PHP, Ruby, Rust y C/C++** con sus extensiones, manifiestos de paquetes (`pyproject.toml`, `requirements*.txt`, `package.json`, `tsconfig.json`, `pom.xml`, `build.gradle*`, `go.mod`, `*.csproj`, `composer.json`, `Gemfile`, `Cargo.toml`, `CMakeLists.txt`, `Dockerfile`), *lockfiles* y directorios de dependencias/compilación a omitir.
   - Extrae de forma estática y acotada (≤ 64 KiB, sin ejecutar scripts ni leer `.env`) únicamente **nombres de dependencias declaradas** en los 6 manifiestos estructurados de texto plano (`pyproject.toml`, `requirements*.txt`, `package.json`, `composer.json`, `Cargo.toml`, `go.mod`).
2. **Protocolo enchufable `LanguageAnalyzer` + `AnalyzerRegistry`:**
   - `project_scan.py` delega el análisis de cada archivo al analizador registrado para su lenguaje.
   - Hoy `PythonAstAnalyzer` (`SF-PY-001`) es el analizador AST activo; los otros 9 lenguajes se reportan explícitamente como `inventory_only` (nunca se afirma cobertura de seguridad que no existe).
3. **Topología en `ProjectScanReport`:**
   - Se añade `topology: ProjectTopology` con lenguajes detectados/analizados, manifiestos y conteo de dependencias, carpetas de primer nivel, raíces de paquetes (*package roots*) y profundidad máxima, visible tanto en CLI (`terminal.py`) como en la web bilingüe (`#proj-topology-card`).
4. **Hoja de ruta de alcance de reglas por lenguaje (5 familias críticas comunes):**
   Para evitar programar 10 parsers a mano desde cero, los siguientes analizadores enchufarán gramáticas **Tree-sitter** (o adaptadores dedicados autorizados en `.venv`) implementando `LanguageAnalyzer` con 5 familias transversales mapeadas a OWASP/CWE:
   - **F1 · Inyección de comandos / shell** (CWE-78): `subprocess(shell=True)` / `os.system` (Python), `child_process.exec` (JS/TS), `Runtime.exec`/`ProcessBuilder` (Java), `exec.Command("sh","-c",...)` (Go), `Process.Start` (C#), `shell_exec`/`exec` (PHP), `system`/`%x` (Ruby), `Command::new("sh")` (Rust), `system`/`popen` (C/C++).
   - **F2 · Ejecución dinámica de código** (CWE-94/95): `eval`/`exec` (Python, JS/TS, PHP, Ruby), reflexión/carga dinámica insegura (Java, C#).
   - **F3 · Deserialización insegura** (CWE-502): `pickle.loads`/`yaml.load` (Python), `ObjectInputStream` (Java), `BinaryFormatter` (C#), `unserialize` (PHP), `Marshal.load`/`YAML.load` (Ruby).
   - **F4 · Inyección SQL por interpolación/concatenación** (CWE-89): consultas construidas por concatenación o *f-strings*/template literals en drivers SQL de cada lenguaje.
   - **F5 · Secretos literales, criptografía débil y TLS inseguro** (CWE-798/327/295) + **SCA sobre manifiestos** (CVEs en dependencias ya inventariadas) + **Contenedores (`Dockerfile`)**.

## Límites y nota académica

- En esta iteración **solo Python ejecuta reglas AST (`SF-PY-001`)**. Los otros 9 lenguajes cuentan con detección, manifiestos, extracción básica de nombres de dependencias y omisión segura de carpetas de compilación/dependencias, pero **no** tienen reglas AST de vulnerabilidades activas todavía.
- **Nota académica.** El patrón *Registry + Protocol* desacopla el recorrido seguro del repositorio (*intake + topology*) del motor de análisis sintáctico de cada lenguaje. Así es como las plataformas reales (Semgrep, CodeQL, Snyk) escalan a múltiples ecosistemas: un único pipeline auditable y múltiples gramáticas/reglas intercambiables.
