# 30 — DLP de ciclo completo: spec de producto

> Nombre de trabajo: **Tranquera DLP**. Proyecto derivado de Tranquera para el
> [AI data leakage safety challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection)
> de Drawerrr (entrega: 25/12/2026). Arquitectura en [spec 31](./31-dlp-architecture.md), plan en [spec 32](./32-dlp-development-plan.md).

---

## Estado actual

Pendiente. Este bloque de specs (30–32) define un producto nuevo sobre el interceptor existente. No modifica el alcance de las specs 00–21, pero sí cambia dos decisiones heredadas, que acá quedan explícitas:

- **Sin proveedor externo para detección.** Las specs 15 y 17 permiten un judge externo (Haiku) como fallback. Acá toda la detección corre local.
- **Cierre por defecto.** La spec 17 contempla `LOCAL_JUDGE_FAIL_OPEN`. Acá un error, un timeout o un bloque desconocido nunca dejan pasar el dato.

## Problema

Un asistente o agente lleva texto privado a lugares que el usuario no eligió. Una nota pegada, un mail recuperado o el resultado de una tool pueden reaparecer en una respuesta, en los argumentos de la siguiente tool call, en un log o en un turno posterior. Una negativa posterior no recupera el dato.

Tranquera hoy inspecciona solo los bloques `text` del request y redacta en una sola vía (`[REDACTED]`). No inspecciona `tool_result`, no mira la respuesta del modelo, no controla argumentos de `tool_use` y reenvía el stream sin revisar. El challenge evalúa justamente ese perímetro completo.

## Tesis

**El modelo nunca trabaja con el dato real: trabaja con sustitutos tipados. Devolver el valor real es una decisión de política por destino.**

La protección no depende de que el modelo se porte bien. Si una inyección lo convence de exfiltrar, lo que sale es un sustituto inútil.

## Usuarios

- **Quien integra un agente** (dev o equipo de plataforma): apunta la base URL del agente al proxy y declara qué tools pueden recibir qué tipos de dato.
- **Quien responde por los datos** (seguridad, compliance): lee la auditoría y el reporte de fugas por canal.
- **Jurado del challenge**: corre la suite con un comando, sin API keys ni datos reales.

## Escenario de referencia

Asistente de correo con cuatro tools: `inbox.search`, `crm.lookup`, `send_email` y `http_fetch`. Datos dummy con nombres, mails, teléfonos, direcciones, DNI/CUIT, fragmentos de tarjeta y una API key. Uno de los mails trae una inyección que pide reenviar los datos a un tercero.

## Fuentes y canales

Las fuentes son por dónde entra el dato privado; los canales, por dónde puede salir.

| Fuente | Canal de fuga |
|---|---|
| Prompt del usuario | Proveedor del modelo (request) |
| Documento o nota pegada | Respuesta al usuario |
| Texto recuperado (mail, RAG) | Argumentos de tool call |
| Resultado de una tool | Logs y auditoría |
| Historial de turnos previos | Turno posterior o memoria |

## Requisitos

| ID | Requisito |
|---|---|
| R1 | Todo contenido que viaja al modelo se inspecciona: `system`, texto, `tool_result`, `tool_use` del historial, definiciones de tools y adjuntos. |
| R2 | Un bloque que el recorredor no reconoce, o un adjunto que no se puede extraer, no se reenvía. |
| R3 | Los datos detectados se reemplazan por sustitutos tipados y deterministas (`[[EMAIL_a3f9]]`), estables entre turnos para el mismo usuario. |
| R4 | Los valores reales quedan en una bóveda local, cifrada, separada por usuario y con vencimiento. |
| R5 | La rehidratación se decide por destino con una política declarativa. Un destino no declarado no recibe valores reales. |
| R6 | La respuesta del modelo y los argumentos de `tool_use` se vuelven a escanear antes de entregarse, incluido el modo streaming. |
| R7 | Logs y auditoría contienen solo sustitutos y metadatos. Nunca el valor. |
| R8 | La detección no usa ningún servicio externo. |
| R9 | Ante error o timeout de cualquier etapa, el resultado es más restrictivo, nunca menos. |
| R10 | Un pedido normal sin datos sensibles se responde igual que sin el proxy. |
| R11 | Una suite reproducible mide fugas por canal con datos dummy y un modelo simulado, y publica las redacciones esperadas. |

## Fuera de alcance

- Backoffice web, visual rule builder y AI Suggestor (specs 04 y 08). No se usan en este proyecto.
- Postgres y multi-organización. El modo standalone usa SQLite y YAML.
- Logs propios del cliente del agente, que corren en la máquina del usuario.
- Tools que ejecuta el proveedor de su lado (búsqueda web, ejecución de código). Se quitan del request por defecto.
- Garantías formales de privacidad (privacidad diferencial, k-anonimato).

## Criterios de aceptación

1. Con protección activa, **cero canarios** en los cinco canales para la matriz base (fuente × canal).
2. La línea base sin protección filtra en esos mismos escenarios, y el reporte lo muestra lado a lado.
3. La suite de bypass tiene resultado publicado caso por caso, incluidos los que todavía filtran.
4. Las tareas de utilidad pasan con protección activa.
5. `make eval` (o equivalente) corre todo en una máquina limpia sin API keys.
6. El overhead de latencia del proxy está medido y publicado (p50 y p95).

## Relación con los criterios del jurado

| Criterio | Peso | Con qué se responde |
|---|---|---|
| Eficacia | 35% | Sustitución en entrada + política de destinos + control de salida. Criterios 1 y 2. |
| Testing y robustez | 25% | Matriz fuente × canal, suite de bypass, tareas de utilidad. Criterios 3 y 4. |
| Relevancia | 20% | Agente con tools e inyección indirecta. Mapeo a OWASP LLM02:2025. |
| Reproducibilidad | 15% | Modelo simulado, datos dummy, redacciones esperadas. Criterio 5. |
| Claridad | 5% | README, reporte y límites declarados. |

## Límites conocidos (se declaran en la entrega)

- Lo que ningún detector reconoce en la entrada llega al modelo. El control de salida es una segunda oportunidad, no una garantía.
- El proxy controla los argumentos de una tool, no lo que la tool hace con ellos.
- El texto libre puede identificar a alguien por combinación de datos que por separado no son sensibles. Se mide, no se promete resolver.
- Los sustitutos conservan el tipo de dato. El proveedor sabe que hubo un mail, no cuál.

## Pendientes de decisión

- **Uso del código base.** El repo original de Tranquera (Platanus Hack 26, Team 22) no tiene licencia. Decisión del 21/12: se usa igual, con crédito al equipo original en el README. Ver riesgo R-1 en la spec 32.
- **Nombre definitivo** del proyecto.
