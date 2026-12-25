# ADR 0025 — Primera investigación de contexto por alerta

## Problema

Un recorrido inconcluso significa que el comprobador no pudo reproducir todos
los pasos que explican de dónde sale el comando. ¿Qué información ayudaría
a continuar? Para ensayar esa tarea usamos los cuatro ejemplos inconclusos de
la colección sintética de referencia. La CLI acepta solo esos identificadores.

| Ejemplo | Límite observado |
| --- | --- |
| `call-result` | El recorrido se detiene al recibir el resultado de otra llamada. |
| `branch-inconclusive` | El flujo de control impide seguir una sola secuencia de asignaciones. |
| `expression-inconclusive` | La expresión supera el alcance del trazador. |
| `module-trace-boundary` | La llamada está fuera del ámbito de función admitido. |

## Decisión

1. La aplicación carga un ejemplo empaquetado y analiza localmente sus bytes
   sin ejecutarlos. Reutiliza el detector y `investigate_finding` del coordinador.
2. `FindingInvestigator` comprueba la coherencia del resultado y exige un
   patrón corroborado con recorrido inconcluso. Una alerta sin trazado,
   ya reproducida o con referencias incompatibles se detiene antes del modelo.
3. `TraceContext` 1.0 admite el motivo y pares de tipo de paso y resultado.
   Excluye rutas, ubicaciones, símbolos, huellas, código, comentarios, etiquetas
   de referencia, limitaciones en texto libre y declaraciones humanas.
   Reducir el contexto limita la precisión que podemos pedirle al modelo.
4. El investigador recibe por inyección un `LLMHarness`. La tarea
   `finding-context.v1` pide una hipótesis condicional, un dato faltante y una
   pregunta. Pydantic comprueba estructura, longitudes y campos adicionales.
   Una salida inválida es un error técnico, con código de salida 2.
5. SentinelForge añade la huella local de la alerta al resultado y conserva
   `trace_result=inconclusive` y `run.verification_status=unverified`.
   El texto de la propuesta puede equivocarse. El agente carece de herramientas
   para cambiar decisiones, escribir en SQLite o publicar preguntas al Monitor.

## Demostración y pruebas

```powershell
$sf = '.\.venv\Scripts\python.exe'
& $sf -m sentinelforge.cli investigate-example call-result --format json
& $sf -m pytest -q tests/test_investigator.py tests/test_llm_harness.py tests/test_llm_gemini.py tests/test_finding_coordinator.py
```

En la prueba local de `call-result`, el comprobador dejó sin resolver el primer
paso y reprodujo la asignación y la llamada. El simulador preguntó qué datos
utiliza la otra función para construir el valor que devuelve. Los cuatro
ejemplos usaron respuestas prefijadas. El ejercicio demuestra que el flujo
funciona y conserva los límites de la evidencia. Falta evaluar la utilidad
de las preguntas generadas frente a una referencia independiente.

La CLI usa `mock` por defecto. Para probar un caso con Gemini, hace falta
[configurarlo](../28_MODULO_LLM.md) y añadir `--provider gemini --allow-external`
a la primera orden de ejemplo. Esto transmite la plantilla fija, el esquema y
las categorías del recorrido. Puede consumir cuota y cada invocación es nueva.
Las pruebas automáticas bloquean la red.

## Experimento del 24 de diciembre de 2026

Se enviaron los cuatro contextos sintéticos a `gemini-helium`, una sola vez
por caso, con un máximo de 1024 tokens de generación y el nivel de razonamiento
predeterminado. El adaptador devolvió `llm_incomplete` en las cuatro ejecuciones.
Ninguna produjo una propuesta utilizable. La implementación inicial agrupaba
todos los estados distintos de `completed` bajo ese código y descartaba los
contadores de consumo. No podemos deducir el motivo exacto ni el costo.

El adaptador distingue ahora los estados del proveedor y permite fijar el
nivel de razonamiento. La hipótesis a contrastar es que el presupuesto de
generación pudo agotarse antes de completar el JSON. En la segunda ronda
mantuvimos el límite y el prompt y cambiamos el nivel a `low`.
Las pruebas locales comprueban el parámetro, el rechazo de valores desconocidos,
la clasificación de estados y la conservación de contadores sin texto parcial.

### Segunda ronda con razonamiento bajo

El 24 de diciembre se ejecutó primero `call-result` y, tras validar su propuesta,
los otros tres ejemplos. Se utilizó `gemini-helium` con `finding-context.v1`,
1024 tokens máximos y cero reintentos. El nivel se cambió solo para esta
ejecución. Los cuatro resultados pasaron la validación de estructura. En cada
caso la huella y el contexto coincidieron con los del simulador local.

| Ejemplo | Tiempo del harness | Entrada | Salida | Tokens totales |
| --- | ---: | ---: | ---: | ---: |
| `call-result` | 2634 ms | 403 | 112 | 515 |
| `branch-inconclusive` | 3637 ms | 400 | 111 | 511 |
| `expression-inconclusive` | 2716 ms | 398 | 107 | 505 |
| `module-trace-boundary` | 2452 ms | 398 | 101 | 499 |
| **Total** | **11 439 ms** | **1599** | **431** | **2030** |

El proveedor informó cero tokens de razonamiento en los cuatro recibos.
El promedio fue de 2,86 segundos por solicitud. Estos números corresponden
solo a la segunda ronda. Un intento por caso y la falta de contadores previos
impiden establecer la causa de los errores anteriores o una tasa de éxito general.

### Revisión de las preguntas frente a los ejemplos

- **Otra llamada.** Tanto el simulador como Gemini preguntaron por los datos
  de origen. Gemini también preguntó por el criterio que determina el retorno.
- **Bifurcación.** Gemini preguntó qué condición determina el valor. Es una
  pista concreta para revisar la rama que cambia el argumento.
- **Expresión.** Gemini preguntó de forma general por la construcción del valor.
  El simulador fue más específico al preguntar por cada parte variable.
- **Límite de función.** Gemini dio por sentado en el contexto faltante que una
  función externa construía el comando. El ejemplo pasa un literal directamente
  en el módulo. La categoría `function_out_of_scope` describe un límite del
  trazador y no establece dónde se originó el dato. Una pregunta más precisa
  sería «¿El valor se escribe directamente en la llamada o se calcula antes?».

Los cuatro recorridos conservaron `inconclusive` y las propuestas,
`unverified`. Este contraste manual permite identificar una premisa errónea.
Queda pendiente una evaluación independiente de la utilidad de las preguntas.

**Nota académica.** El coordinador establece dónde se detuvo el análisis.
El investigador propone qué preguntar. Una buena pregunta orienta la
siguiente comprobación. Para cambiar el estado del hallazgo todavía hace
falta evidencia independiente.

El [ADR 0026](0026-verificador-de-premisas.md) recoge la comprobación local
de una premisa por ejemplo y el formato opcional `finding-context.v2`.
