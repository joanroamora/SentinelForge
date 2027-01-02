# SentinelForge AI

**Multi-Agent Security Analysis Platform**  
**Estado:** workspace local con detector Python acotado, corroboración de la fuente e investigación del origen del comando mediante asignaciones simples en una función, con comprobador separado. Expedientes SQLite versionados y contexto humano sin verificar. Disponible por CLI/API/web, con una demo simulada identificada.

El coordinador local guarda el progreso por alerta. Al reabrir el expediente con
el archivo original puedes continuar los pendientes desde la terminal, la web o la API.

El [módulo LLM](docs/28_MODULO_LLM.md) permite probar una pregunta de contexto
con un simulador local o con Gemini. El acceso externo viene desactivado.
Los escaneos y los expedientes siguen funcionando sin claves.

La evaluación local añade 28 casos sintéticos etiquetados y métricas separadas de detección/localización/trazado. El motor 1.8 reconoce imports en bloques `if True` de módulo formados solo por imports y sin `else`, además de hasta ocho capturas encadenadas, las anotaciones admitidas y los ámbitos independientes ya soportados. Con corroboración y trazado acotado del argumento, localiza 19/19 señales y sus 19 recorridos coinciden con las referencias, incluidos 4 inconclusos. Las etiquetas son de desarrollo, sin auditoría independiente; no miden seguridad general.

El evaluador 1.1 permite elegir ese corpus `baseline` o un [desafío separado de 20 casos](docs/19_CORPUS_DE_DESAFIO.md): `evaluate --corpus challenge` localiza 13/13 señales y sus recorridos coinciden con las referencias con el motor 1.8, frente a 12/13 en 1.7. Ambos corpus conservan etiquetas y hash; resolverlos no acredita cobertura en proyectos reales. La [capa de imports constantes](docs/24_IMPORTS_CONSTANTES_DE_MODULO.md) explica la comparación, el rechazo de imports competidores y las fronteras del trazado que se conservan.

## Misión

SentinelForge AI analiza artefactos de software autorizados (código, dependencias, Docker e infraestructura como código), investiga hallazgos con subagentes especializados, efectúa verificaciones independientes y produce informes auditables. El producto se usa desde:

- **CLI local / CI-CD / runners:** ejecución no interactiva, reporte en JSON y SARIF; opcionalmente envía el análisis al servidor.
- **API HTTP:** entrada común para artefactos, eventos, preguntas, aportes humanos e informes.
- **Interfaz web:** panel de análisis, revisión de evidencias y diálogo con el modo Monitor.

Las tres interfaces **comparten modelos, reglas de negocio y motor de análisis**; no implementan tres motores distintos.

## Principios de producto

1. **Evidencia antes que opinión:** los agentes no inventan pruebas de explotabilidad.
2. **Los aportes humanos pertenecen al informe:** se almacenan y citan como declaraciones del usuario, con autoría, fecha, contenido y estado de verificación. Su inclusión no implica verificación automática.
3. **Falsos positivos y negativos medibles:** el objetivo no es suprimir alertas, sino priorizarlas y justificar cada decisión.
4. **No ejecutar artefactos no confiables** sin una infraestructura de aislamiento específica, aprobada y probada.
5. **Offline-first para el núcleo local:** el MVP puede funcionar con un analizador ficticio/determinista y sin API keys. Servicios LLM y escáneres reales se agregan por adaptadores controlados.
6. **Sin instalaciones globales de paquetes Python:** usar siempre `.venv` y el intérprete de ese entorno.

## Alcance inicial del MVP

Un flujo vertical demostrable: un proyecto Python de prueba es recibido por CLI o API; se genera una señal de hallazgo de una fixture controlada; el orquestador solicita evidencia a subagentes de investigación y verificación; se formula una pregunta humana; la respuesta queda registrada, afecta la evaluación de contexto sin convertirse automáticamente en prueba; se emite un reporte con evidencias y limitaciones.

**Fuera del MVP:** escaneo activo no autorizado, ejecución de código de terceros, autenticación empresarial completa, Kubernetes, certificación de que una aplicación es segura, remediación automática y biometría real.

## Documentación

- [Visión del producto](docs/01_PRODUCTO_Y_REQUISITOS.md)
- [Arquitectura y contratos](docs/02_ARQUITECTURA_Y_CONTRATOS.md)
- [Roadmap académico](docs/03_ROADMAP_ACADEMICO.md)
- [Backlog técnico y de producto (Pasos 2–4)](docs/BACKLOG.md)
- [Iteración 1: vertical slice de demostración](docs/04_ITERACION_1_VERTICAL_SLICE.md)
- [Iteración 2: expediente SQLite local](docs/05_ITERACION_2_PERSISTENCIA_SQLITE.md)
- [Consultar y editar el historial desde la web](docs/06_HISTORIAL_WEB.md)
- [Confiabilidad HTTP y CI](docs/07_CONFIABILIDAD_HTTP_Y_CI.md)
- [Ciclo simulado persistente: estados y recuperación](docs/08_CICLO_DEMO_PERSISTENTE.md)
- [Investigación y verificación simuladas](docs/09_INVESTIGACION_SIMULADA.md)
- [Monitor mínimo persistente](docs/10_MONITOR_PERSISTENTE.md)
- [Primer detector Python local](docs/11_DETECTOR_PYTHON_LOCAL.md)
- [Expedientes reales, workspace y CLI visual](docs/12_EXPEDIENTES_Y_WORKSPACE.md)
- [Corroboración de señales con la fuente original](docs/13_CORROBORACION_DE_FUENTES.md)
- [Origen del comando y comprobación por paso](docs/14_ORIGEN_DEL_COMANDO.md)
- [Evaluación local: corpus, métricas y límites](docs/15_EVALUACION_LOCAL.md)
- [Imports locales: mejora medida y compatibilidad](docs/16_IMPORTS_LOCALES.md)
- [Ámbito de parámetros y guía de capas para empezar](docs/17_AMBITO_DE_PARAMETROS_Y_GUIA.md)
- [Alias por asignación: alcance y medición 1.3](docs/18_ALIAS_POR_ASIGNACION.md)
- [Corpus seleccionables y evaluación de desafío](docs/19_CORPUS_DE_DESAFIO.md)
- [Alias locales: motor 1.4 y trazado 1.2](docs/20_ALIAS_LOCALES_DE_FUNCIONES.md)
- [Asignaciones en funciones independientes: motor 1.5](docs/21_ASIGNACIONES_EN_FUNCIONES_INDEPENDIENTES.md)
- [Alias anotados de módulo: motor 1.6](docs/22_ALIAS_ANOTADOS_DE_MODULO.md)
- [Cadenas de alias de módulo: motor 1.7](docs/23_CADENAS_DE_ALIAS_DE_MODULO.md)
- [Imports constantes de módulo: motor 1.8](docs/24_IMPORTS_CONSTANTES_DE_MODULO.md)
- [Consolidación local: validación y evidencia](docs/25_CONSOLIDACION_LOCAL.md)
- [Referencias externas locales y procedencia declarada](docs/26_REFERENCIAS_EXTERNAS.md)
- [Probar el paquete instalable en un entorno limpio](docs/27_VALIDACION_DEL_PAQUETE.md)
- [Coordinador por alerta y recuperación del trabajo](docs/adr/0023-coordinador-por-alerta.md)
- [Módulo LLM, configuración y demo de Gemini](docs/28_MODULO_LLM.md)
- [ADR 0024 · Proveedores LLM y autorización de salida](docs/adr/0024-proveedores-llm.md)
- [ADR 0025 · Primer investigador de contexto por alerta](docs/adr/0025-investigador-de-contexto.md)
- [ADR 0026 · Verificador independiente de premisas](docs/adr/0026-verificador-de-premisas.md)
- [ADR 0027 · Informe legible, web simplificada e i18n](docs/adr/0027-informe-claro-web-simplificada-i18n.md)
- [ADR 0028 · Agente investigador y verificador en expedientes reales](docs/adr/0028-agente-en-expedientes-reales.md)
- [ADR 0029 · Escaneo de proyecto (directorio local y ZIP seguro)](docs/adr/0029-escaneo-proyecto-directorio-y-zip.md)
- [ADR 0030 · Arquitectura base multilenguaje (10 lenguajes y manifiestos)](docs/adr/0030-arquitectura-multilenguaje-y-manifiestos.md)
- [ADR 0031 · Rulepacks declarativos actualizables, 5 familias AST Python, secretos redactados y Dockerfile](docs/adr/0031-rulepacks-actualizables-y-reglas-transversales.md)
- [ADR 0032 · Motor AST multilenguaje aislado con Tree-sitter (10 lenguajes)](docs/adr/0032-motor-ast-multilenguaje-treesitter.md)
- [ADR 0033 · SCA offline-first de dependencias (CVE/OSV) y paquetes de avisos actualizables](docs/adr/0033-sca-dependencias-y-paquetes-osv-actualizables.md)
- [ADR 0034 · Exportación SARIF 2.1.0 y modo CI/CD determinista](docs/adr/0034-exportacion-sarif-y-modo-ci-determinista.md)
- [ADR 0021: referencias externas locales](docs/adr/0021-referencias-externas-locales.md)
- [ADR 0020: validación local y evidencia](docs/adr/0020-validacion-local-y-evidencia.md)
- [ADR 0019: imports constantes de módulo](docs/adr/0019-imports-constantes-de-modulo.md)
- [ADR 0018: cadenas acotadas de alias de módulo](docs/adr/0018-cadenas-acotadas-de-alias-de-modulo.md)
- [ADR 0017: alias anotados de módulo](docs/adr/0017-alias-anotados-de-modulo.md)
- [ADR 0016: asignaciones locales de funciones independientes](docs/adr/0016-asignaciones-locales-de-funciones-independientes.md)
- [ADR 0015: alias locales y captura del callable](docs/adr/0015-alias-locales-y-captura-del-callable.md)
- [ADR 0014: corpus de desafío separado](docs/adr/0014-evaluacion-con-corpus-seleccionables.md)
- [ADR 0013: alias de funciones por asignación](docs/adr/0013-alias-de-funciones-por-asignacion.md)
- [ADR 0012: parámetros de funciones independientes](docs/adr/0012-parametros-de-funciones-independientes.md)
- [ADR 0011: imports locales y compatibilidad](docs/adr/0011-imports-locales-y-compatibilidad.md)
- [ADR 0010: corpus y evaluación local](docs/adr/0010-corpus-y-evaluacion-local.md)
- [ADR 0009: origen local del comando](docs/adr/0009-origen-local-del-comando.md)
- [ADR 0008: corroboración estática](docs/adr/0008-corroboracion-estatica-de-fuentes.md)
- [ADR 0007: expedientes y presentación](docs/adr/0007-expedientes-reales-y-presentacion.md)
- [ADR 0006: detector local y contrato separado](docs/adr/0006-detector-python-local.md)
- [ADR 0005: Monitor y respuestas inmutables](docs/adr/0005-monitor-minimo-persistente.md)
- [ADR 0004: roles simulados y trazas](docs/adr/0004-roles-simulados-y-trazas.md)
- [ADR 0001: persistencia local con SQLite](docs/adr/0001-persistencia-sqlite-local.md)
- [Mapa visual del estado actual](docs/diagrams/estado-actual.svg)
- [Reglas permanentes para Codex](AGENTS.md)
- [Primer encargo para Codex](prompts/01_PRIMERA_ITERACION_CODEX.md)

## Inspeccionar un archivo Python local

Con el entorno existente, desde la raíz de trabajo actual:

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli scan-file tests/fixtures/local_scan/shell_enabled.py
```

`scan-file` lee un `.py` relativo de hasta 64 KiB y observa llamadas reconocidas a `subprocess` con `shell=True` literal. No importa ni ejecuta el archivo. Devuelve hash, ubicación y señales sin verificar; no demuestra explotabilidad ni garantiza seguridad cuando no encuentra coincidencias. No guarda el resultado en SQLite. Consulta [alcance, errores y límites](docs/11_DETECTOR_PYTHON_LOCAL.md).

Para guardar el expediente y consultarlo en la web local:

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli scan tests/fixtures/local_scan/shell_enabled.py --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli scans --format pretty
```

La web acepta un archivo elegido por el usuario, conserva resultados y contexto humano y descarta el código fuente tras procesarlo. La CLI usa tablas en terminales y JSON en pipes; `--format json` lo fuerza explícitamente. Más detalles en [workspace y expedientes](docs/12_EXPEDIENTES_Y_WORKSPACE.md).

Para ver el emblema **SF 3D** girando sobre su eje vertical:

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli logo --seconds 6 --format pretty
```

La animación aparece brevemente en los resultados visuales. `--no-animation` antes del comando la desactiva; pipes y JSON mantienen su salida sin animación.

Para corroborar un expediente, usar el archivo original con `scan-verify ID ARCHIVO --submission-id UUID --format pretty` o la sección **Corroboración de la fuente** en la web. Se compara el hash y se revisa el patrón con una implementación separada. El resultado crea una nueva revisión; no confirma explotabilidad ni verifica las declaraciones humanas. Consulta [alcance y ejemplos](docs/13_CORROBORACION_DE_FUENTES.md).

Después de corroborar, `scan-trace ID ARCHIVO --submission-id UUID --format pretty` o **Origen del comando** en la web reconstruye asignaciones simples dentro de una función y contrasta los pasos con otra estrategia. El diagrama y el árbol de terminal distinguen recorridos reproducidos, inconclusos y no reproducidos. Se guardan identificadores y ubicaciones, sin valores literales ni código. Consulta [límites, contrato y ejemplos](docs/14_ORIGEN_DEL_COMANDO.md).

## Reanudar una investigación por alerta

En la web, abre un expediente y elige una alerta en **Coordinador de alertas**.
Aporta el archivo original. El coordinador corrobora esa señal, rastrea el argumento
cuando corresponde y guarda el resultado de la comprobación independiente.
Cada alerta terminada crea una revisión. Puedes cerrar la aplicación entre alertas.

El ejemplo local contiene dos señales. En PowerShell, desde la raíz del repositorio:

```powershell
$sfPython = '.\.venv\Scripts\python.exe'
$ejemplo = 'tests/fixtures/local_scan/argument_origins.py'
$expediente = (& $sfPython -m sentinelforge.cli scan $ejemplo --format json | Out-String) | ConvertFrom-Json
& $sfPython -m sentinelforge.cli scan-coordinator $expediente.id $ejemplo --signal $expediente.report.signals[0].fingerprint --format pretty
& $sfPython -m sentinelforge.cli scan-coordinator $expediente.id --format pretty
& $sfPython -m sentinelforge.cli scan-coordinator $expediente.id $ejemplo --format pretty
```

La última orden procesa las alertas que siguen pendientes. Cada invocación arranca
un proceso nuevo. Al repetirla con los mismos bytes se recuperan los resultados
guardados. El JSON del expediente conserva la evidencia en cada revisión.
El [diseño y el contrato HTTP](docs/adr/0023-coordinador-por-alerta.md) explican
qué pasa con un fallo técnico, una señal inconclusa y los expedientes anteriores.

## Probar el módulo LLM sin conexión

Desde la raíz y con la `.venv` existente, estas dos órdenes funcionan sin clave.

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli llm-demo --provider mock --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli llm-status --provider gemini --format json
```

Para configurar Gemini, guarda `GEMINI_API_KEY` solo en el `.env` local ignorado
por Git. La [guía del módulo](docs/28_MODULO_LLM.md) explica cómo autorizar una
prueba sintética, leer la respuesta y añadir otros proveedores.

## Investigar un ejemplo inconcluso paso a paso

El investigador toma el resultado del coordinador y propone una hipótesis,
el dato que falta y una pregunta. La orden usa un ejemplo sintético del
corpus local y un simulador por defecto, aunque el `.env` seleccione Gemini.

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli investigate-example call-result --format pretty
```

Prueba también `branch-inconclusive`, `expression-inconclusive` y
`module-trace-boundary`. Usa `--format json` para ver el contexto reducido
y el resultado por separado. La propuesta queda sin verificar y la orden
no crea expedientes ni modifica el Monitor. El [ADR 0025](docs/adr/0025-investigador-de-contexto.md)
describe las entradas, los límites y la opción de prueba externa.

## Comprobar una premisa del investigador

Una premisa es una idea que podemos contrastar con el ejemplo original.
Prueba el caso en el que el simulador supone que otra llamada produjo el valor.

```powershell
$sf = '.\.venv\Scripts\python.exe'
& $sf -m sentinelforge.cli investigate-example module-trace-boundary --with-premise --format pretty
& $sf -m sentinelforge.cli verify-example module-trace-boundary --format pretty
```

La segunda orden genera la misma propuesta de prueba y la comprueba localmente.
Encuentra texto literal en la línea 2, columna 16. Esto contradice la premisa.
El riesgo sigue sin verificar. Para repetir la prueba con una propuesta guardada,
consulta el [ADR 0026](docs/adr/0026-verificador-de-premisas.md). El verificador
funciona sin clave y se limita a los cuatro ejemplos sintéticos.

## Escanear proyectos completos y gestionar rulepacks declarativos

Para inspeccionar un directorio local o un archivo `.zip` en memoria (sin extraer a disco ni ejecutar código) aplicando el *rulepack* declarativo activo (`sentinelforge-core@1.1.0`: **50 reglas** con AST real en los **10 lenguajes objetivo** vía Python AST + Tree-sitter aislado, secretos redactados y `Dockerfile`) y el motor **SCA offline-first** (`sentinelforge-osv-core@1.0.0`, avisos CVE/OSV sobre manifiestos y *lockfiles* en 8 ecosistemas):

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli scan-dir . --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli scan-zip proyecto.zip --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli rules-status --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli advisories-status --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli advisories-verify mi_pack_osv.json --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli advisories-install mi_pack_osv.json --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli advisories-rollback --format pretty
# Sincronización opcional contra api.osv.dev (envía solo ecosistema, nombre y versión; requiere consentimiento):
.\.venv\Scripts\python.exe -m sentinelforge.cli advisories-sync . --allow-external --format pretty
# Modo CI/CD no interactivo (códigos de salida: 0=PASS/WARN, 1=FAIL, 2=ERROR, 3=PARTIAL) + SARIF 2.1.0:
.\.venv\Scripts\python.exe -m sentinelforge.cli ci-scan src --policy warn --fail-on high --sarif-out sentinelforge.sarif --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli export-sarif <ID_EXPEDIENTE> --out reporte.sarif
```

Tanto los *rulepacks* como los paquetes de avisos OSV son datos JSON declarativos verificados por SHA-256 (y firma HMAC-SHA256 opcional); nunca ejecutan código externo. Consulta [ADR 0029](docs/adr/0029-escaneo-proyecto-directorio-y-zip.md), [ADR 0030](docs/adr/0030-arquitectura-multilenguaje-y-manifiestos.md), [ADR 0031](docs/adr/0031-rulepacks-actualizables-y-reglas-transversales.md), [ADR 0032](docs/adr/0032-motor-ast-multilenguaje-treesitter.md), [ADR 0033](docs/adr/0033-sca-dependencias-y-paquetes-osv-actualizables.md) y [ADR 0034](docs/adr/0034-exportacion-sarif-y-modo-ci-determinista.md).

## Validar la base local antes de integrar cambios

Con la `.venv` existente, desde la raíz:

```powershell
.\.venv\Scripts\python.exe scripts/validate_local.py
```

En Linux/macOS, usar `./.venv/bin/python scripts/validate_local.py`.
El comando exige el entorno del repositorio y ejecuta Ruff, pytest y ambos
corpus por CLI. Guarda logs, evaluaciones JSON y un manifiesto en una carpeta
única de `.local/validation/`, ignorada por Git. Comprueba que las evaluaciones
pertenezcan al motor y las referencias actuales y compara la huella del código
antes y después. Un fallo detiene las comprobaciones siguientes.

La CI usa el mismo comando en su matriz existente. Esta evidencia local no
acredita una ejecución remota, construcción del wheel ni auditoría independiente.
No instala dependencias ni publica cambios. Consulta [alcance, códigos de salida
y límites](docs/25_CONSOLIDACION_LOCAL.md).

## Comparar referencias aportadas localmente

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli --no-animation evaluate-file tests/fixtures/evaluation/external_reference.json --format pretty
```

`evaluate-file` acepta un corpus sintético JSON local de hasta 512 KiB con
identidad propia y procedencia declarada. Usa el mismo motor y exige coincidencia
de todas las referencias, incluidas fronteras. La autoría sigue sin autenticar y
las etiquetas sin auditoría independiente; el ejemplo solo demuestra el formato.
No ejecuta las fuentes ni crea expedientes. Consulta [contrato, códigos de salida
y límites](docs/26_REFERENCIAS_EXTERNAS.md).

## Ejecutar la demo local

Para medir el motor con las referencias sintéticas incorporadas, sin crear expedientes ni ejecutar las fuentes:

```powershell
.\.venv\Scripts\python.exe -m sentinelforge.cli --no-animation evaluate --format pretty
.\.venv\Scripts\python.exe -m sentinelforge.cli --no-animation evaluate --corpus challenge --format pretty
```

`evaluate --format json` permite conservar y comparar resultados. El código de salida es 0 si coinciden las referencias en alcance, 1 si discrepan y 2 ante error técnico. Las fronteras conocidas se mantienen visibles aunque el gate de regresión pase. Consulta [definiciones y línea base](docs/15_EVALUACION_LOCAL.md).

La demo crea un reporte sintético para comprobar que CLI y API comparten el mismo motor. No analiza ni ejecuta código, y no afirma detectar vulnerabilidades.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\sentinelforge.exe demo
.\.venv\Scripts\python.exe -m uvicorn sentinelforge.api:app --reload
```

Los análisis se guardan en `.sentinelforge/analyses.sqlite3` y sobreviven al reinicio. Para cambiar la ruta solo en esa sesión de PowerShell:

```powershell
$env:SENTINELFORGE_DATABASE_PATH = ".local\sentinelforge.sqlite3"
```

### Linux / macOS

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[dev]'
./.venv/bin/python -m pytest
./.venv/bin/sentinelforge demo
./.venv/bin/python -m uvicorn sentinelforge.api:app --reload
```

Los análisis se guardan en `.sentinelforge/analyses.sqlite3`. Para cambiar la ruta en esa sesión:

```bash
export SENTINELFORGE_DATABASE_PATH=.local/sentinelforge.sqlite3
```

La web queda en `http://127.0.0.1:8000/` y la documentación HTTP en `http://127.0.0.1:8000/docs`.

El [ciclo simulado persistente](docs/08_CICLO_DEMO_PERSISTENTE.md) permite iniciar, consultar y avanzar fases desde CLI/API, recuperando el progreso tras reiniciar. Sus fases son marcadores de demostración; el reporte se publica al completar el ciclo.

Detalles: [vertical slice](docs/04_ITERACION_1_VERTICAL_SLICE.md) y [persistencia local](docs/05_ITERACION_2_PERSISTENCIA_SQLITE.md).

No ejecutar `pip install` ni herramientas Python fuera de `.venv`. No hace falta activar el entorno si se invocan sus binarios mediante rutas explícitas. La explicación de clases, pruebas y límites está en `docs/04_ITERACION_1_VERTICAL_SLICE.md`.
