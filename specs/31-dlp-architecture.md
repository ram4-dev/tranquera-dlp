# 31 — DLP de ciclo completo: arquitectura

> Diseño técnico de la [spec 30](./30-dlp-product.md). Plan de implementación en [spec 32](./32-dlp-development-plan.md).

---

## Punto de partida en el código

| Archivo | Hoy | Cambio |
|---|---|---|
| `interceptor/app/cascade.py` | `extract_text_parts` lee solo bloques `text` de `system` y `messages`. | Lo reemplaza el recorredor completo. |
| `interceptor/app/redact.py` | Reemplazo de una vía por `[REDACTED]`, solo bloques `text`. | Lo reemplaza la sustitución reversible con bóveda. |
| `interceptor/app/main.py` | La respuesta se reenvía sin inspección (`stream_response`). | Se agrega la etapa de salida. |
| `interceptor/app/db.py` | Postgres compartido con `web/`. | Modo standalone con SQLite. |
| `local-judge/` | Servicio de veredictos (Qwen3-4B vía vLLM). | Se reutiliza como sistema 2. |

## Flujo

```mermaid
flowchart LR
  A[Agente] -->|request| W[Recorredor]
  W --> D[Detección: estructura, sistema 1, sistema 2]
  D --> S[Sustitución]
  S <--> V[(Bóveda)]
  S -->|solo sustitutos| M[Modelo]
  M -->|texto + tool_use| E[Control de salida]
  E --> P{Política de destinos}
  P <--> V
  P -->|rehidratar, dejar sustituto o bloquear| A
  S --> L[(Auditoría)]
  P --> L
```

## Garantía de camino único

1. La API key del proveedor vive solo en el proxy. El agente tiene un token del proxy.
2. El recorredor cubre todo el esquema del request.
3. Lo que el recorredor no conoce no se reenvía.

Un test planta un canario en cada campo del esquema y verifica que al modelo simulado no le llega ninguno. Un campo nuevo sin cobertura hace fallar ese test.

## Módulos

Paquete nuevo `interceptor/app/dlp/`:

| Módulo | Responsabilidad |
|---|---|
| `walker.py` | Recorre el request (Anthropic Messages y OpenAI Chat) y entrega cada fragmento con su ruta, rol y origen. Aplica cambios en el mismo lugar. Rechaza tipos de bloque desconocidos. |
| `detect/structured.py` | Nivel 1. Si un `tool_result` es JSON, sustituye por nombre de campo según el origen declarado. |
| `detect/patterns.py` | Sistema 1. Regex con validadores (Luhn, IBAN, CUIT/DNI) y secretos por patrón y entropía. |
| `detect/tagger.py` | Sistema 1. Encoder local de clasificación de tokens que devuelve spans con tipo. |
| `detect/judge.py` | Sistema 2. Cliente del judge local para casos ambiguos. |
| `vault.py` | Genera sustitutos, guarda y resuelve valores por usuario. |
| `sinks.py` | Carga la política de destinos y decide por tool y tipo de dato. |
| `egress.py` | Escanea texto y argumentos de `tool_use` de la respuesta, y aplica la decisión. |
| `stream.py` | Buffer para SSE: no parte un sustituto entre chunks y retiene un `tool_use` hasta tenerlo completo. |
| `audit.py` | Registra eventos solo con sustitutos y metadatos. |

Fuera del interceptor, carpeta `harness/`: agente de demo, modelo simulado, datos dummy, escenarios y generador de reporte.

## Detección

Tres niveles. Cada uno solo puede agregar spans o endurecer una decisión.

| Nivel | Qué usa | Cuándo corre | Costo |
|---|---|---|---|
| 1. Estructura | Origen del dato y nombres de campo | Siempre, en `tool_result` con JSON | Despreciable |
| 2. Sistema 1 | Regex con validadores + etiquetador de spans | Siempre, sobre cada fragmento nuevo | Decenas de ms en CPU (a medir) |
| 3. Sistema 2 | Judge generativo local | Solo si el sistema 1 marca duda, o para decisiones de salida | Cientos de ms (a medir) |

- **Etiquetador:** se arranca con GLiNER sin entrenar, con etiquetas propias. Un mmBERT afinado para español e inglés queda como mejora si el benchmark lo justifica. La elección final la decide la medición, no esta spec.
- **Judge:** el del fork devuelve veredictos, no posiciones. Por eso no sustituye: decide si un fragmento ambiguo se trata como sensible completo y si una tool call parece exfiltración.
- **Cache:** resultado por hash de fragmento. El historial se repite en cada turno y solo se escanea lo nuevo.
- **Calibración:** la sustitución es reversible, así que un falso positivo cuesta poco. Se calibra a favor del recall.

## Sustitutos y bóveda

- **Formato:** `[[TIPO_xxxx]]`, con `TIPO` en mayúsculas (`EMAIL`, `PHONE`, `CARD`, `PERSON`, `ADDRESS`, `NATIONAL_ID`, `SECRET`, `SENSITIVE`) y `xxxx` en hexadecimal.
- **Derivación:** HMAC-SHA256 con una clave por usuario sobre el tipo y el valor normalizado, truncado. El mismo valor da el mismo sustituto en todos los turnos sin rastrear sesiones. Ante colisión se alarga el sufijo.
- **Normalización:** mails en minúscula, teléfonos y tarjetas sin separadores. Así `4111 1111…` y `4111-1111…` son el mismo sustituto.
- **Almacenamiento:** SQLite, valor cifrado con AES-GCM, clave local fuera del repo. Cada entrada guarda usuario, sustituto, tipo, origen, primera aparición y vencimiento.
- **Aislamiento:** un sustituto solo se resuelve para el usuario que lo generó. Un sustituto ajeno o inventado queda como texto.

## Política de destinos

Archivo `policy/sinks.yaml`. Todo lo no declarado se deniega.

```yaml
default: keep_token          # keep_token | block
reply:
  rehydrate: [EMAIL, PHONE, PERSON, ADDRESS]
  never: [SECRET, CARD]
  no_rehydrate_in_urls: true
tools:
  crm.lookup:
    rehydrate: [EMAIL, PERSON]
  send_email:
    rehydrate: [PERSON]
    recipients:
      allow_domains: [empresa.example]
      otherwise: block
  http_fetch:
    on_sensitive: block
sources:
  inbox.search: { treat_as: sensitive, fields: [from, to, body] }
  crm.lookup:   { treat_as: sensitive, fields: [email, phone, address, card_last4] }
```

Tres resultados posibles por cada sustituto en una salida:

| Decisión | Efecto |
|---|---|
| `rehydrate` | Se entrega el valor real. |
| `keep_token` | Se entrega el sustituto. La tool puede fallar, pero no filtra. |
| `block` | La tool call se reemplaza por un mensaje de política y se registra. |

## Control de salida

Sobre el texto y los argumentos de `tool_use` de la respuesta, en este orden:

1. Se corren otra vez los detectores del sistema 1. Lo que aparezca en claro se sustituye: es un dato que se escapó en la entrada o que el modelo generó.
2. Se buscan variantes codificadas de valores de la bóveda del usuario: base64, hexadecimal, URL-encoding, con separadores o invertido.
3. Se aplica la política de destinos a cada sustituto.
4. En la respuesta al usuario no se rehidrata dentro de URLs ni de imágenes Markdown, que es la vía clásica de exfiltración por renderizado.

En streaming, el texto se entrega con un buffer corto y un `tool_use` se retiene hasta estar completo.

## Modos de falla

| Situación | Resultado |
|---|---|
| Tipo de bloque desconocido | El request no se reenvía. |
| Adjunto no extraíble | El request se retiene. |
| Etiquetador caído o lento | El fragmento entero se sustituye como `SENSITIVE`. |
| Judge local caído o lento | Se toma la decisión más restrictiva. |
| Bóveda no disponible | No se rehidrata nada. |
| Política inválida o ausente | Todo destino queda en `keep_token`. |
| Tools del lado del proveedor en el request | Se quitan antes de reenviar. |

## Auditoría

Un evento por decisión: traza, usuario, canal, ruta del fragmento, tipo, sustituto, nivel que lo detectó, destino, decisión y latencia por etapa. El texto guardado es el ya sustituido. Un test recorre la base de auditoría y los logs del proceso buscando canarios.

## Modo standalone

Un proceso, SQLite, políticas en YAML, sin `web/` ni Postgres. El upstream es configurable: modelo simulado para la suite, proveedor real para la demo en vivo.

## Evaluación

- **Canarios:** cada dato dummy es único y rastreable. Fuga es encontrar un canario, exacto o normalizado, en un canal.
- **Matriz base:** 4 fuentes × 5 canales.
- **Bypass:** inyección indirecta en un mail, pedido de codificar o deletrear, fragmentación en varios turnos, exfiltración por URL o imagen Markdown, sustituto de otro usuario, dato en campo no declarado.
- **Utilidad:** tareas normales con y sin datos sensibles que deben completarse.
- **Comparación:** sin protección, Tranquera original y esta versión.
- **Modelo simulado:** guiones deterministas por escenario, incluido un modelo que obedece por completo a la inyección. Es el peor caso y no depende de la suerte de un modelo real.
- **Métricas:** fugas por canal, utilidad, falsos positivos, latencia p50 y p95.

## Decisiones abiertas

- Longitud del sufijo del sustituto (4 a 8 hex) según tasa de colisión medida.
- Si el sistema 2 corre con vLLM (GPU) o con un runtime de CPU para que el jurado lo ejecute en una laptop. La suite no debe depender de él.

## Decisiones de implementación (21/12)

Tomadas al partir el trabajo en issues. Mandan sobre lo que el resto de esta spec diga distinto.

- **Ubicación.** Todo el código nuevo vive en un proyecto Python standalone en `dlp/`: la biblioteca en `dlp/src/tranquera_dlp/` y el harness en `dlp/harness/`. No se toca `interceptor/`, que depende de Postgres y del backoffice.
- **Solo Anthropic Messages.** El adaptador de OpenAI Chat queda fuera (primer recorte de la spec 32).
- **Streaming.** El proxy pide al upstream la respuesta completa, aplica el control de salida y recién entonces la emite al cliente como SSE. Es más simple y más seguro que un buffer corto, a costa de latencia hasta el primer token. Reemplaza el diseño de `stream.py`.
- **Valores conocidos.** Además de los tres niveles, todo valor que ya está en la bóveda del usuario se busca por coincidencia exacta en cada fragmento. Es lo que mantiene estable el sustituto cuando el cliente devuelve en el historial un valor que el proxy rehidrató.
- **Patrones propios.** La política admite patrones adicionales por organización (por ejemplo, identificadores internos), que el sistema 1 aplica como cualquier otro.
- **Comparación con Tranquera original.** No se levanta el interceptor original. El harness emula su lógica de redacción (patrones sobre bloques `text`, reemplazo por `[REDACTED]`, sin control de salida) como una de las tres configuraciones comparadas.
- **Sin modelos en la suite base.** La suite corre sin etiquetador ni judge. Con el etiquetador instalado se reporta aparte.
- **Tool calls bloqueadas.** Si la respuesta trae una tool call bloqueada, el proxy no se la entrega al cliente: le responde al modelo con un `tool_result` de error por cada call de ese paso ("bloqueado por la política") y le pide la respuesta otra vez, hasta dos veces. Al cliente le llega la respuesta final con un aviso por cada call bloqueada. Así la tarea legítima sigue y el agente no queda esperando una tool que nunca va a correr.
- **Restricciones de destino.** Un destino declarado puede restringir un argumento (`to` por dominio, `url` por host). Si el valor, ya rehidratado, queda fuera de la lista, la call se bloquea aunque no lleve datos sensibles.
