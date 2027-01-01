# ADR 0027 — Informe legible en CLI/web, vista de expediente simplificada e i18n

- **Estado:** implementado localmente
- **Fecha:** 2026-12-26

## Problema

Al ejecutar un análisis desde la CLI o desde la interfaz web, el usuario no veía con suficiente claridad **qué se había revisado** (motor, versión, regla evaluada, progreso por alerta y qué quedó fuera de alcance). Además:

1. En la CLI (`scan-report --format pretty`), los resultados por alerta guardados por el coordinador (`finding_results`, contrato `1.3`) y las limitaciones del motor (`report.limitations`) no se presentaban en pantalla.
2. En la web (`#view-case`), tres formularios distintos pedían reingresar el archivo original al mismo nivel (corroboración global, coordinador por alerta y trazado global), generando complejidad innecesaria mientras los datos clave del informe permanecían ocultos dentro del JSON plegado.
3. La interfaz web estaba fija en español y carecía de selector de idioma.

## Decisión

Mantener **intactos** los contratos Pydantic, los endpoints HTTP y el esquema SQLite 7, mejorando únicamente la capa de presentación local (CLI y web estática sin dependencias externas):

1. **Informe enriquecido en CLI (`src/sentinelforge/terminal.py`):**
   - Muestra un panel de resumen explícito («Informe de inspección · qué se revisó») con archivo, estado explicado, motor y versión (`sentinelforge-python-ast`), versión de Python, regla `SF-PY-001`, modo AST sin ejecución ni LLM, progreso por alerta y huella SHA-256.
   - Presenta cada hallazgo con ubicación, huella corta, estado de comprobación y mensaje en formato legible para terminales estrechas (sin envolver columnas angostas) y mantiene salida JSON intacta con `--format json`.
   - Renderiza los resultados individuales del coordinador (`finding_results`), las limitaciones (`report.limitations`) y próximos pasos contextuales.
2. **Vista web simplificada (`index.html`, `app.js`, `app.css`):**
   - Añade el panel superior **Resumen de lo revisado** (`#case-summary` / `#case-facts`) con veredicto operativo, datos técnicos clave, progreso de comprobación y comando CLI equivalente.
   - Muestra una columna de progreso de comprobación en el historial y el estado de comprobación directamente sobre cada tarjeta de señal.
   - Destaca **Comprobación independiente por alerta** (`#case-coordinator`) como flujo principal y agrupa los formularios globales clásicos (`#case-review` y `#case-trace`) dentro de un bloque plegable (`#case-legacy-tools`), que se abre automáticamente solo si el expediente ya tiene evidencia global heredada.
   - Saca las limitaciones (`#case-limitations`) a una sección visible fuera del JSON crudo.
3. **Multilenguaje cliente (`static/i18n.js`) y selector superior derecho:**
   - Se añade un selector de idioma accesible (`#lang-select`, Español `ES` / English `EN`) en `.topbar-right`, persistido en `localStorage` bajo `sentinelforge.lang`.
   - El HTML servido inicialmente conserva el español por defecto (compatibilidad con entregas y pruebas existentes).
   - Toda traducción actualiza únicamente `textContent`, `placeholder` y `aria-label` (nunca `innerHTML`), preservando la protección frente a XSS y sin añadir frameworks ni CDNs.
   - Los textos no confiables (nombres de archivo, declaraciones humanas, errores personalizados) permanecen literales.

## Límites y nota académica

- La internacionalización aplica a la interfaz web; la salida visual de la CLI continúa en español por compatibilidad con el conjunto de pruebas actual y podrá internacionalizarse en una iteración posterior si se requiere.
- Esta mejora aclara qué revisa el detector actual (`SF-PY-001` en un archivo `.py`), pero **no amplía la cobertura de seguridad** ni conecta modelos LLM a expedientes reales.
- **Nota académica.** Separar *modelo de dominio/contratos* de *presentación* (adaptadores CLI y web) permitió reorganizar el informe y añadir internacionalización (*i18n*) sin tocar persistencia, migraciones ni reglas de seguridad. Un informe útil en seguridad debe responder siempre tres preguntas: *qué se revisó*, *qué se observó y en qué estado de verificación está*, y *qué quedó fuera de alcance*.
