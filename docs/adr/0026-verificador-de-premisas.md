# ADR 0026 — Verificación independiente de una premisa

## Problema

En [la prueba con Gemini](0025-investigador-de-contexto.md), el investigador
supuso que otra función construía el comando de `module-trace-boundary`.
El trazador solo había indicado que la llamada estaba fuera de una función.
¿Podemos comprobar esa suposición sin confiar en la explicación del modelo?

## Decisión

El investigador propone una **premisa** (*premise*), una afirmación concreta
que se puede contrastar. El segundo agente, `VerificationAgent`, aplica reglas
locales y repetibles. Una segunda clave o una segunda consulta al modelo serían
innecesarias para leer la estructura de una expresión.

1. `investigate-example --with-premise` solicita `finding-context.v2`. Añade
   `premise` a la hipótesis, el contexto faltante y la pregunta. El modelo
   sigue recibiendo únicamente las categorías del recorrido y la tarea.
2. El verificador vuelve a generar la señal desde los bytes del ejemplo.
   Exige una única huella coincidente, repite la corroboración y el recorrido
   del coordinador y coteja el contexto. Una discrepancia detiene el proceso.
3. Un proceso separado recibe los bytes originales y la ubicación de la
   llamada. Lee el árbol de sintaxis abstracta (*AST*) sin ejecutar la fuente.
   Desconoce la premisa, la explicación y las etiquetas de referencia.
   Tiene límites de 64 KiB de entrada, 20 000 nodos y cinco segundos.
4. El verificador comprueba el hash de la fuente y la ubicación devuelta.
   Después compara la observación con la premisa. El informe
   `premise_verification` 1.0 contiene las huellas de la alerta, la propuesta
   normalizada y la fuente, y las posiciones de la llamada y de la observación.
   Las columnas cuentan bytes UTF-8 desde 1. Se omiten el texto generado y
   los valores literales del código.

El comprobador distingue estas formas para un solo argumento posicional
y la opción explícita `shell=True`.

| Premisa | Observación admitida |
| --- | --- |
| `literal` | Se pasa texto literal directamente. |
| `call_result` | Se pasa una llamada directa o un nombre asignado a una llamada en la sentencia anterior. |
| `conditional_assignment` | El `if` anterior, sin `else`, contiene una única asignación al nombre usado. |
| `compound_expression` | El argumento directo es una operación binaria. |
| `unknown` | El investigador se abstiene o la estructura excede estas reglas. |

Para una asignación previa se exige que la llamada esté sola o en un
`return`, en el mismo cuerpo de módulo o función. La coincidencia de formas
conocidas produce `supported` y dos formas conocidas distintas producen
`contradicted`. Si falta la premisa o alguna forma es `unknown`, se obtiene
`inconclusive`. Un error de entrada o de ejecución devuelve código 2.
Una comparación realizada devuelve 0 incluso si contradice la premisa.

## Repetir sin conexión

Desde la raíz, la primera orden usa el simulador local con una premisa
equivocada a propósito. La segunda muestra una premisa respaldada.

```powershell
$sf = '.\.venv\Scripts\python.exe'
& $sf -m sentinelforge.cli verify-example module-trace-boundary --format pretty
& $sf -m sentinelforge.cli verify-example call-result --format json
$tmp = '.local/verify-' + [guid]::NewGuid().ToString('N')
& $sf -m pytest -q -p no:cacheprovider --basetemp $tmp tests/test_verifier.py
```

Para comprobar una propuesta ya guardada, usa `--receipt` con una ruta
relativa a `.local/investigator/`. Se acepta el JSON de `investigate-example`
o el envoltorio local con `example` y `report`, en UTF-8 y de hasta 32 KiB.
El archivo se lee sin modificarlo. La fuente siempre es el ejemplo empaquetado.

- **Versión 1.0**. El texto libre carece de una premisa estructurada. Sin
  `--check` el resultado permanece inconcluso. Con `--check` se registra
  `premise_source=explicit_check` para distinguir la prueba elegida por quien
  revisa el caso. No se atribuye al modelo la elección de esa categoría.
- **Versión 2.0**. Se usa `run.output.premise` y se registra
  `premise_source=proposal`. Intentar sustituirla con `--check` produce un error.

Si tienes el recibo v1 en `.local/investigator/ronda1/modulo.json`, puedes
contrastar la idea de que el argumento proviene de otra llamada con esta orden.

```powershell
& $sf -m sentinelforge.cli verify-example module-trace-boundary --receipt ronda1/modulo.json --check call_result --format pretty
```

## Observación del 24 de diciembre de 2026

Se volvieron a leer cuatro propuestas v1 de la segunda ronda de Gemini.
Las cuatro quedaron inconclusas al omitir `--check`. Al elegir manualmente
una prueba por ejemplo se obtuvieron estos resultados, sin llamadas nuevas
al proveedor y sin cambios en los archivos de entrada.

| Ejemplo | Prueba elegida | Forma observada | Línea y columna | Resultado |
| --- | --- | --- | --- | --- |
| `call-result` | `call_result` | `call_result` | 3, 15 | Respaldada |
| `branch-inconclusive` | `conditional_assignment` | `conditional_assignment` | 4, 9 | Respaldada |
| `expression-inconclusive` | `compound_expression` | `compound_expression` | 3, 27 | Respaldada |
| `module-trace-boundary` | `call_result` | `literal` | 2, 16 | Contradicha |

En Windows y Python 3.14.10, `scripts/validate_local.py` aprobó Ruff y
963 pruebas. Se omitieron dos por las limitaciones locales para crear
enlaces simbólicos y tuberías FIFO. Los 48 casos de regresión conservaron
las 32 señales esperadas y cuatro recorridos inconclusos. Durante las pruebas
locales del adaptador se simuló la conexión y se bloqueó la red.

## Prueba de los dos agentes con Gemini real

El 24 de diciembre de 2026, hora de Chicago, se hicieron cuatro solicitudes
autorizadas a `gemini-helium` con `finding-context.v2`, razonamiento `low`,
límite de 1024 tokens de generación por caso y cero reintentos. La entrada
de cada ejemplo contenía el motivo del límite y las categorías de los pasos.
El código original y las etiquetas de referencia permanecieron locales.

Las cuatro propuestas superaron la validación de estructura. El verificador
leyó directamente `premise` de cada propuesta, sin intervención manual.

| Ejemplo | Premisa de Gemini | Forma observada | Resultado | Tiempo del harness | Tokens totales |
| --- | --- | --- | --- | ---: | ---: |
| `call-result` | `call_result` | `call_result` | Respaldada | 2941 ms | 637 |
| `branch-inconclusive` | `unknown` | `conditional_assignment` | Inconclusa | 1912 ms | 671 |
| `expression-inconclusive` | `unknown` | `compound_expression` | Inconclusa | 2550 ms | 645 |
| `module-trace-boundary` | `unknown` | `literal` | Inconclusa | 2978 ms | 598 |
| **Total** | | | | **10 381 ms** | **2551** |

Gemini informó 2095 tokens de entrada, 456 de salida y cero de razonamiento.
Al repetir la verificación sin conexión, los cuatro informes coincidieron
con los de la primera ejecución. Las observaciones locales también coincidieron
con las de v1. La selección de premisas cambió entre las rondas, por lo que
los recuentos de premisas respaldadas no son directamente comparables.

En el caso del módulo, Gemini se abstuvo de indicar una llamada como origen.
Su pregunta todavía sugería un origen previo, aunque el texto estaba escrito
directamente en la línea 2. El campo `unknown` deja la comparación abierta.
Conviene revisar por separado si la pregunta aporta información que falta.

## Límites y nota académica

Esta muestra sirve para reproducir un error y comprobar la separación de roles.
Una ejecución por ejemplo no permite estimar la precisión general de Gemini.
Las huellas permiten cotejar datos, pero no autentican
al autor del recibo. Un cambio de fuente, ruta, detector o versión de Python
puede impedir que coincida la huella de la señal.

El resultado solo describe la sintaxis del argumento. Por ejemplo, ver una
asignación dentro de un `if` deja abierta la pregunta de si se ejecutó esa rama.
Por ello se conservan `trace_result=inconclusive` y `risk_status=unverified`.
La CLI se limita a los cuatro ejemplos sintéticos y deja intactos los
expedientes, las preguntas y el Monitor.
