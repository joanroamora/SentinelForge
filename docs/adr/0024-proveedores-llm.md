# ADR 0024 — Proveedores LLM y autorización de salida

Decisión del 24 de diciembre de 2026. Implementada para la demo local.

## Problema

Queremos probar Gemini y poder comparar otros proveedores más adelante. El
detector y el coordinador funcionan sin conexión. Un error de autenticación o
de red no debe bloquear un análisis ni modificar una decisión de seguridad.

## Decisión

El paquete `sentinelforge.llm` reúne las responsabilidades de ejecución comunes
en `LLMHarness`. La CLI usa una tarea sintética con plantilla versionada. El
registro se construye con objetos de confianza en cada configuración.

```mermaid
classDiagram
    class LLMHarness {
        +from_environment(providers)
        +status() ProviderStatus
        +run(prompt, output_type, allow_external) LLMRun
    }
    class LLMProvider {
        <<abstract>>
        +generate(prompt, schema, settings) ProviderReply
    }
    LLMHarness --> LLMSettings
    LLMHarness --> LLMProvider
    LLMProvider <|-- MockProvider
    LLMProvider <|-- GeminiProvider
```

- El adaptador traduce una única petición y sus errores al contrato común.
  La selección, la autorización, los reintentos y la validación Pydantic
  pertenecen al ejecutor. Cambiar de proveedor tras un fallo requeriría
  autorizar otro destino, por lo que el fallo se devuelve al solicitante.
- El simulador usa una respuesta fija y la misma validación de salida.
  El contrato genérico admite distintos tipos de respuesta por tarea.
- Gemini utiliza HTTPS de la biblioteca estándar para evitar una dependencia
  nueva. Seguimos el [ejemplo REST de salida estructurada de Google](https://aistudio.google.com/docs/structured-output)
  con `POST /v1beta/interactions` y `Api-Revision: 2026-05-20`. Esta decisión
  exige mantener el adaptador al cambiar la API. La clave viaja en una cabecera
  al host fijo de Google. El cliente no sigue redirecciones ni activa herramientas.
- La [API de interacciones](https://aistudio.google.com/docs/interactions-overview)
  recibe `store=false`. El CLI no guarda el intercambio. El resultado incluye
  intentos, duración y consumo informado para la respuesta final. El límite de
  tokens de salida no establece un presupuesto monetario.

## Riesgos y límites

| Riesgo | Control y límite pendiente |
| --- | --- |
| Envío accidental de código | La CLI acepta únicamente la demo incluida. El interruptor local y el consentimiento por invocación son obligatorios para salir. Un futuro uso con datos reales requiere otra decisión de minimización y autorización. |
| Fuga de credenciales | El archivo local queda ignorado por Git. La clave se excluye de la representación y serialización de la configuración. La CLI solo expone códigos de error. El operador debe proteger el directorio local. |
| Respuesta manipulada | Se admiten hasta 64 KiB de respuesta y 16 384 caracteres de texto. La demo rechaza campos extra, llamadas a herramientas y respuestas incompletas. El texto sigue siendo una sugerencia que puede contener errores. |
| Doble consumo | Cero reintentos por defecto. Si se habilitan, solo aplican a 429 y 503. Un timeout no se reintenta automáticamente. Repetir la orden externa crea una petición nueva. |
| Cambio de versión o de cuota | Las pruebas automáticas simulan HTTP. La prueba externa documentada en la guía acredita la compatibilidad observada en esa ejecución concreta. |

No se modifican los contratos de análisis, el esquema SQLite, el Monitor ni los
adaptadores web y HTTP. La [guía operativa](../28_MODULO_LLM.md) recoge la
configuración, las pruebas y un ejemplo de ampliación.
