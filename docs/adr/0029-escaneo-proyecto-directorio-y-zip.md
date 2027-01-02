# ADR 0029 — Escaneo de proyecto (directorio local y ZIP seguro en memoria)

- **Estado:** implementado localmente
- **Fecha:** 2027-01-01

## Problema

Hasta el [ADR 0028](0028-agente-en-expedientes-reales.md), SentinelForge solo podía inspeccionar un archivo `.py` individual de hasta 64 KiB por expediente. Para analizar repositorios reales hacía falta soportar **directorios locales** desde CLI y **archivos `.zip`** desde web/API/CLI, manteniendo las defensas estrictas contra *zip bombs*, *path traversal*, enlaces simbólicos y exposición de archivos ocultos como `.env`.

## Decisión

Añadir un flujo dedicado de **expedientes de proyecto** (`ProjectScanCase`, contrato `1.0`, prefijo `proj-<sha256>`) compartido por CLI, API y web a través de `AnalysisService`, reutilizando el detector AST aislado existente (`scan_source_bytes`, motor `1.8`) archivo por archivo:

1. **Límites defensivos y modelo de amenazas (`src/sentinelforge/project_scan.py`):**
   - **ZIP en memoria sin extracción a disco:** límite de carga `2 MiB` en streaming (`413 archive_too_large`), máximo `1,000` entradas, profundidad máxima `12`, rechazo *fail-closed* ante *path traversal* (`..`, rutas absolutas, unidades Windows), enlaces simbólicos UNIX (`S_ISLNK`), entradas cifradas, rutas duplicadas y ratios de compresión sospechosos (>100× por encima de 16 KiB) o tamaño descomprimido acumulado superior a límites.
   - **Directorios locales:** raíz validada sin enlaces simbólicos; recorre ordenadamente omitiendo directorios ocultos (`.git`, `.venv`, `.env`) y carpetas de dependencias/caché (`__pycache__`, `node_modules`, `venv`, `__MACOSX`), nunca sigue enlaces simbólicos (`symlink_skipped`) y respeta `100` archivos `.py` por proyecto (`64 KiB` por archivo, `2 MiB` totales, presupuesto de `45 s`).
   - **Transparencia total en el informe:** el contrato diferencia archivos `.py` revisados, hallazgos agrupados por archivo, errores técnicos por archivo, entradas omitidas con motivo explícito y conteo de archivos no Python fuera de alcance. Un expediente solo obtiene `COMPLETED` si no hubo señales, errores ni omisiones por límite/seguridad; en caso contrario conserva `PARTIAL` o `ERROR`.
2. **Persistencia inmutable (migración SQLite 7 → 8):**
   - Se añade la tabla `project_scan_revisions` con triggers `NO UPDATE` / `NO DELETE` (`project_scan_revisions_are_immutable`) y evento append-only `project_scan_revision_created`, conservando intactas todas las tablas anteriores y sin almacenar jamás el código fuente ni `.env`.
3. **Adaptadores unificados (CLI, API y Web bilingüe):**
   - **CLI:** `scan-dir [DIRECTORIO]`, `scan-zip ARCHIVO.zip`, `project-scans` y `project-report ID`, con informe legible en `terminal.py` y JSON limpio con `--format json`.
   - **API:** `POST /v1/project-scans?filename=repo.zip` (`application/octet-stream` o `application/zip`, mismo origen, concurrencia compartida), `GET /v1/project-scans` y `GET /v1/project-scans/{id}`.
   - **Web (`ES`/`EN`):** selector `Archivo .py` / `Proyecto .zip` en Nuevo análisis (incluye ejemplo ZIP controlado de 3 archivos generado localmente), pestaña `Proyectos (.zip / dir)` en Expedientes y vista consolidada `#view-project` con descarga JSON y cero uso de `innerHTML`.

## Límites y nota académica

- Sigue evaluando únicamente `SF-PY-001` archivo por archivo: no hace flujo de datos entre archivos ni revisa dependencias, secretos, Docker o IaC (registrado en el [backlog](../BACKLOG.md), Pasos 2–4).
- La corroboración por alerta y el agente IA permanecen a nivel de archivo individual (`scan` / `scan-coordinator` / `scan-investigate`); el informe de proyecto indica el comando exacto para profundizar en un archivo con hallazgos.
- **Nota académica.** Un archivo comprimido es una superficie de ataque clásica (*Zip Slip* por *path traversal*, enlaces simbólicos empaquetados y *zip bombs* que agotan memoria o disco). Inspeccionar el ZIP estrictamente en memoria con lectura acotada por flujo —sin confiar en el tamaño declarado en la cabecera— y validar cada entrada antes de abrirla neutraliza toda una familia de fallos sin necesitar privilegios del sistema operativo.
