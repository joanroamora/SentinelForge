# ADR 0023 — Coordinar y recuperar investigaciones por alerta

## Problema

El rastreo original del expediente necesita corroborar todos sus patrones antes
de investigar el argumento. Un patrón sin corroborar puede detener otros cuyo
origen sí se puede estudiar. Además, interesa recuperar el trabajo al cerrar la aplicación.

## Decisión

Cada tarea se identifica por el expediente y la huella de una señal. El coordinador
lee la revisión guardada en SQLite y comprueba que los bytes aportados tienen la
huella del archivo original. Para cada tarea pendiente usa el comprobador de fuente.
Si reproduce el patrón, el investigador propone un recorrido y otro proceso comprueba
los pasos en la fuente. Ambos trabajan con una sola señal y solo leen el archivo.

| Etapa de la tarea | Significado |
|---|---|
| `pending` | Falta una comprobación terminada. La tarea se puede reanudar con el archivo original. |
| `source_review` | El patrón quedó inconcluso o el comprobador no lo reprodujo. La razón se conserva. |
| `argument_trace` | Se comprobó el recorrido. Su resultado puede ser pasos reproducidos, inconcluso o sin reproducir. |

La revisión del caso 1.3 añade `finding_results`, con la decisión de fuente,
su fecha y versión y, cuando corresponde, la hipótesis y la verificación de cada paso.
El riesgo sigue sin verificar. El contexto humano conserva autor, rol y estado.
Una tarea terminada significa que se agotó esta comprobación estática.

La revisión y su evento se insertan en una misma transacción SQLite. Una segunda
petición con la misma identidad recupera el resultado guardado. Dos peticiones
simultáneas pueden repetir cálculo en memoria, pero solo una publica la revisión
de esa alerta. Los procesos de análisis trabajan fuera de la transacción.
Un fallo técnico permite reintentar la alerta desde su inicio. En un lote de la
CLI se conservan los avances de las demás, se devuelven los errores por huella y
el proceso termina con código 2.

Los registros 1.0 a 1.2 mantienen su formato histórico. El coordinador reconoce
por señal las comprobaciones disponibles en informes anteriores. Las operaciones
globales de corroboración y trazado siguen disponibles. Cuando existen ambas
formas de evidencia, la vista del coordinador muestra el resultado individual
de esa revisión. El formato 1.3 usa las
tablas existentes de SQLite y requiere esta versión de la aplicación para leerlo.

## Uso y límites

- `GET /v1/local-scans/{id}/coordinator` consulta las tareas. El parámetro
  `revision` permite consultar el estado histórico.
- `PUT /v1/local-scans/{id}/coordinator/{huella}` procesa una tarea con el cuerpo
  `application/octet-stream`. Usa los mismos límites de origen, tamaño y concurrencia
  que el análisis inicial. El archivo tiene un límite de 64 KiB.
- En la terminal, `scan-coordinator ID` consulta el progreso. Añadir el archivo
  procesa los pendientes. `--signal HUELLA` limita la operación a una alerta.
  La web permite seleccionar una alerta y abrir los pasos de su recorrido.
- El alcance inicial es un único archivo Python con hasta 100 señales. La
  recuperación ocurre entre alertas. Las revisiones completas consumen más espacio
  a medida que un expediente reúne evidencias. El análisis usa los procesos locales
  existentes y no necesita un modelo de lenguaje.

## Demostración comprobada

Con el ejemplo sintético `tests/fixtures/local_scan/argument_origins.py`, el
expediente empezó en la revisión 1 con dos tareas pendientes. La revisión 2
guardó los pasos reproducidos de la primera alerta. Otro proceso de la terminal
recuperó ese estado. Al reanudar, la revisión 3 registró como inconcluso el
recorrido de la segunda. Repetir la orden devolvió la misma revisión 3.

En Chrome se procesó la primera alerta, se recargó la página y se terminó la
segunda con el archivo original. Se pudieron consultar las dos comprobaciones
y abrir la revisión 2 en modo de lectura. Las pruebas automatizadas también
cubren una ubicación antigua que discrepa de la fuente, un fallo de proceso,
escrituras concurrentes y la reversión de una transacción incompleta.

## Nota académica

Un *checkpoint* es un punto desde el que se puede continuar. Aquí es la revisión
que contiene el resultado de la alerta. La huella responde «¿es el mismo dato?»,
la revisión responde «¿qué se sabía entonces?» y el comprobador responde
«¿qué pasos pude reproducir?». En el ejemplo de la guía, la primera señal tiene
un origen reproducible y la segunda llega a un límite de control de flujo.
