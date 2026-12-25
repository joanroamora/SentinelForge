# 28 — Módulo LLM y primera prueba con Gemini

El objetivo de esta iteración es comprobar que podemos cambiar de proveedor y
validar su respuesta sin conectar un modelo a los escaneos. La tarea de ejemplo
consiste en pedir contexto cuando el recorrido de un comando termina en otra
función. La pregunta y su motivo son una propuesta sin verificar.

## Probar sin clave

En PowerShell, desde la raíz del repositorio, usa la instalación existente.

```powershell
$sf = '.\.venv\Scripts\python.exe'
& $sf -m sentinelforge.cli llm-demo --provider mock --format pretty
& $sf -m sentinelforge.cli llm-status --provider gemini --format json
```

La primera orden usa una respuesta fija. La segunda revisa únicamente la
configuración. Con los valores iniciales muestra `key_configured=false` y
`blocked_reason=llm_external_disabled`. Un estado sin bloqueo indica que se
cumplen los requisitos locales. La validez de la clave, el acceso al modelo y
la cuota se conocen al hacer una solicitud real.

## Preparar Gemini

En [Google AI Studio](https://aistudio.google.com/apikey), elige **Create API key**
y selecciona el proyecto de pruebas. Google crea las nuevas claves de autorización
vinculadas a una cuenta de servicio. Para este adaptador basta con el valor de
la clave de la API de Gemini. Si aparece un 401 inmediatamente después de
crearla, espera un minuto antes de reintentar, como indica la
[guía de autenticación de Google](https://aistudio.google.com/docs/api-key).

1. Usa el archivo `.env` de la raíz. Si falta, créalo una sola vez con
   `if (-not (Test-Path -LiteralPath .env)) { Copy-Item -LiteralPath .env.example -Destination .env }`.
2. Edita `GEMINI_API_KEY` en ese archivo con tu clave de Google AI Studio.
   Mantén vacía la plantilla versionada. Evita pasar claves como argumentos,
   incluirlas en los prompts o compartirlas en el chat.
3. Para habilitar la prueba, cambia `SENTINELFORGE_EXTERNAL_LLM_ENABLED` a `true`.
   Puedes dejar `mock` como proveedor predeterminado y elegir Gemini solo en la
   orden que te interese.
4. Comprueba la configuración de nuevo con `llm-status --provider gemini`.
   Debería indicar que hay una clave y que `blocked_reason` es `null` en JSON.

**La siguiente orden envía la demo sintética a Google y puede consumir cuota o generar costos.**
Ejecuta esta orden solo cuando quieras hacer esa prueba.

```powershell
& $sf -m sentinelforge.cli llm-demo --provider gemini --allow-external --format json
```

El comando envía instrucciones fijas, una breve situación inventada y el
esquema de respuesta. Carece de opciones para recibir un archivo, una ruta,
un expediente o un prompt del usuario. La petición usa `store=false`.
Esta opción desactiva la recuperación posterior de la interacción. Siguen
aplicando las [condiciones del servicio](https://aistudio.google.com/docs/terms)
y la [política de uso de datos según el plan](https://aistudio.google.com/docs/pricing).
Para volver al modo local desactiva `SENTINELFORGE_EXTERNAL_LLM_ENABLED`.

## Configuración

El módulo lee el `.env` del directorio actual solo cuando se solicita un
proveedor. Usa un directorio de confianza. Las variables del proceso tienen
prioridad, incluso si están vacías. La opción `--provider` tiene prioridad
sobre la selección configurada. El lector acepta UTF-8 de hasta 16 KiB, una
asignación literal por línea, comillas simples o dobles opcionales y comentarios
de línea completa con `#`. No admite claves repetidas, interpolación ni comandos.

| Variable | Valor inicial | Uso |
| --- | --- | --- |
| `SENTINELFORGE_LLM_PROVIDER` | `mock` | Selecciona `mock` o `gemini`. |
| `SENTINELFORGE_EXTERNAL_LLM_ENABLED` | `false` | Permite solicitar una ejecución externa con autorización explícita por llamada. |
| `GEMINI_API_KEY` | Vacía | Solo se entrega al adaptador de Gemini. |
| `SENTINELFORGE_LLM_MODEL` | Vacía | Gemini usa `gemini-helium` por defecto. Permite otro identificador compatible con Interactions y JSON. El simulador siempre usa `fixture-v1`. |
| `SENTINELFORGE_LLM_TIMEOUT_SECONDS` | 30 | Entre 1 y 90 segundos por operación de socket. |
| `SENTINELFORGE_LLM_MAX_OUTPUT_TOKENS` | 1024 | Entre 64 y 4096 tokens. Gemini incluye el razonamiento en este límite. |
| `SENTINELFORGE_LLM_THINKING_LEVEL` | Vacía | En Gemini, permite solicitar `low`, `medium` o `high` si el modelo lo admite. Vacía conserva el valor del proveedor. |
| `SENTINELFORGE_LLM_MAX_RETRIES` | 0 | Hasta dos reintentos ante HTTP 429 o 503, con esperas de uno y dos segundos. |

## Interpretar los resultados

`llm-demo` entrega un contrato `llm_run` 1.0 con proveedor, modelo solicitado,
identificador de prompt, intentos, duración total y tokens comunicados por el
proveedor en la respuesta final. `null` significa que falta la medición.
La demo usa `context-question.v1` y solo acepta `question` y `reason` en
`output`. El motor asigna `verification_status=unverified` fuera de esa salida.
El comando no escribe revisiones, preguntas ni decisiones en SQLite.

La consulta de estado devuelve 0 si pudo leer la configuración, incluso si
el acceso está bloqueado. La demo devuelve 0 ante una propuesta válida.
Un error técnico devuelve 2 y un código estable por stderr.

| Código | Acción |
| --- | --- |
| `llm_external_disabled` o `llm_consent_required` | Comprueba el interruptor y el permiso de esta ejecución. |
| `llm_api_key_missing` o `llm_api_key_invalid` | Revisa la variable local y su formato. |
| `llm_unknown_provider` | Elige un adaptador registrado. |
| `llm_timeout` o `llm_connection_failed` | Revisa la conexión. Una petición interrumpida pudo consumir cuota. |
| `llm_invalid_response` o `llm_invalid_output` | La respuesta del servicio o el JSON generado incumplen el contrato. |
| `llm_incomplete` | Gemini indicó una respuesta incompleta. Comprueba el presupuesto de generación. |
| `llm_provider_failed` o `llm_cancelled` | Gemini indicó un fallo o una cancelación. |
| `llm_in_progress`, `llm_action_required` o `llm_continuation_required` | Se necesitaría otro paso. El adaptador no lo inicia automáticamente. |

Google explica cómo el [nivel de razonamiento afecta al límite de salida](https://aistudio.google.com/docs/thinking#token-limits).
Incluso una respuesta sin texto utilizable puede consumir cuota. En Python,
`GeminiStatusError.usage` conserva los contadores disponibles al recibir un
estado diferente de `completed`. La CLI conserva su salida de error breve.

## Extender con otro modelo o proveedor

Cambiar a otro modelo de Gemini compatible requiere ajustar la configuración.
Una API distinta requiere un adaptador. Para añadirlo, hereda de `LLMProvider`,
declara `name`, `default_model` y `key_env`, implementa un intento de
`generate` que devuelva `ProviderReply` y registra una instancia junto a
las existentes en `configured_harness`. El acceso externo se presupone por defecto.
Los nombres se resuelven en el registro explícito, sin importar módulos desde
el archivo de configuración. Una clave de otro proveedor por sí sola no lo habilita.

Por ejemplo, para incorporar OpenAI haría falta implementar y registrar su
propio adaptador y asignarle una variable de credencial diferente. Cada
ejecución selecciona un proveedor. La demo actual ofrece Gemini y el simulador.

El ejemplo ejecutable `CountingProvider` en
[`test_llm_harness.py`](../tests/test_llm_harness.py) muestra una respuesta
con otro contrato. Para ejecutar las pruebas locales sin red usa
`& $sf -m pytest -q tests/test_llm_harness.py tests/test_llm_gemini.py`.

## Evidencia local del 24 de diciembre de 2026

En Windows con Python 3.14.10 pasaron las 46 pruebas nuevas. Con una
credencial simulada y el acceso externo habilitado, omitir el consentimiento
produjo `llm_consent_required` con cero conexiones. La respuesta sintética de
Gemini pasó el mismo contrato de salida que el simulador. Un intento de incluir
un veredicto como campo adicional produjo `llm_invalid_output`.

La validación de `scripts/validate_local.py` aprobó Ruff y 924 pruebas, con dos
omisiones. Los 48 casos sintéticos de regresión del detector mantuvieron las
32 señales esperadas y cuatro recorridos inconclusos. Esta medición corresponde
al análisis estático.

## Prueba autorizada de Gemini del 24 de diciembre de 2026

En una ejecución separada de la suite local se invocó `llm-demo --provider gemini
--allow-external --format json` con el ejemplo sintético `context-question.v1`.
El modelo solicitado fue `gemini-helium`. El primer intento terminó en 4458 ms.
La API informó 280 tokens de entrada, 100 de salida y 617 de razonamiento,
997 en total. Esta observación puntual no estima el costo o la latencia habitual.

La respuesta respetó el contrato de pregunta y motivo. Preguntó por el origen
de los argumentos y su validación previa. El resultado quedó como `unverified`.
La prueba comprueba el intercambio con la API. No evalúa la exactitud del
modelo ni aporta evidencia técnica sobre un expediente.

**Nota académica.** La abstracción `LLMProvider` define el trabajo de un
adaptador. El polimorfismo permite que `LLMHarness` invoque la misma operación
en implementaciones distintas. La inyección de dependencias permite sustituir
la conexión durante las pruebas. Un JSON válido acredita su forma, mientras
que la veracidad de lo escrito requiere evidencia independiente.
Consulta el [ADR 0024](adr/0024-proveedores-llm.md) para los límites de esta entrega.
