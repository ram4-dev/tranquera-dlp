# 32 — DLP de ciclo completo: plan de desarrollo

> Plan para implementar las specs [30](./30-dlp-product.md) y [31](./31-dlp-architecture.md). Sigue los cinco días que propone el challenge. Como quedan cuatro días reales (21 al 25/12), los días 1 y 2 se hacen juntos.

---

## Orden de trabajo

La suite va primero. Define qué significa "no filtra" antes de que exista la protección, y la línea base sin protección tiene que fallar.

| Fase | Día del challenge | Fecha | Resultado |
|---|---|---|---|
| F0 | Preparación | 21/12 | Repo, specs, permiso de uso del código base. |
| F1 | 1 · Escenario de riesgo | 21/12 | Modelo de amenazas y matriz fuente × canal cerrados. |
| F2 | 2 · Entorno de prueba | 21–22/12 | Agente de demo, datos dummy, modelo simulado y línea base que filtra. |
| F3 | 3 · Stack de protección | 22–23/12 | Recorredor, detección, bóveda, política, salida y auditoría. Matriz base en cero. |
| F4 | 4 · Estados de falla | 24/12 | Suite de bypass, sistema 2, utilidad y registro de lo que todavía filtra. |
| F5 | 5 · Reproducible | 25/12 | Un comando, reporte, README en inglés y entrega. |

## Tasks

Cada task es de 4 h o menos y tiene su criterio de terminado.

### F0 — Preparación

- [x] **T0.1** Repo `ram4-dev/tranquera-dlp` con el historial del fork. *Hecho: privado, `main` publicado.*
- [x] **T0.2** Specs 30, 31 y 32.
- [x] **T0.3** Uso del código base de Tranquera. *Decidido el 21/12: se usa sin esperar permiso, con crédito al equipo original en el README.*
- [ ] **T0.4** Modo standalone: SQLite, YAML, sin `web/`. *Hecho: el interceptor levanta sin Postgres y `pytest` pasa.*

### F1 — Escenario de riesgo

- [ ] **T1.1** `docs/threat-model.md`: actores, fuentes, canales, supuestos y fuera de alcance. Mapeo a OWASP LLM02:2025. *Hecho: cada celda de la matriz tiene un escenario con nombre.*

### F2 — Entorno de prueba

- [ ] **T2.1** Datos dummy con canarios en `harness/data/`: inbox, CRM y documentos. *Hecho: generador con semilla fija y lista de canarios por tipo.*
- [ ] **T2.2** Tools simuladas (`inbox.search`, `crm.lookup`, `send_email`, `http_fetch`) que registran lo que reciben. *Hecho: cada tool deja su propio registro inspeccionable.*
- [ ] **T2.3** Agente de demo con bucle de tools contra una base URL configurable. *Hecho: completa una tarea de punta a punta.*
- [ ] **T2.4** Modelo simulado con guiones por escenario, incluido el que obedece a la inyección. *Hecho: mismas salidas en cada corrida.*
- [ ] **T2.5** Verificador de fugas por canal (exacto y normalizado) y reporte. *Hecho: tabla escenario × canal en Markdown y JSON.*
- [ ] **T2.6** Línea base sin protección. *Hecho: el reporte muestra fugas en todos los canales esperados.*

### F3 — Stack de protección

- [ ] **T3.1** `walker.py` para Anthropic Messages y OpenAI Chat, con rechazo de bloques desconocidos. *Hecho: test de canario por campo en verde.*
- [ ] **T3.2** `vault.py`: sustitutos HMAC, normalización, cifrado, aislamiento por usuario, vencimiento. *Hecho: tests de estabilidad, colisión y aislamiento.*
- [ ] **T3.3** `detect/structured.py` y `detect/patterns.py` con validadores. *Hecho: tests por tipo con positivos y negativos.*
- [ ] **T3.4** `detect/tagger.py` con GLiNER y cache por hash. *Hecho: recall y precisión medidos sobre los datos dummy en español e inglés.*
- [ ] **T3.5** Sustitución en el request integrada en `main.py`. *Hecho: canal "proveedor" en cero.*
- [ ] **T3.6** `sinks.py` con validación de la política. *Hecho: política inválida deja todo en `keep_token`.*
- [ ] **T3.7** `egress.py` sin streaming: reescaneo, variantes codificadas y decisión por destino. *Hecho: canales "respuesta" y "tool call" en cero.*
- [ ] **T3.8** `stream.py` para SSE. *Hecho: mismos resultados con y sin streaming.*
- [ ] **T3.9** `audit.py` y barrido de canarios en base y logs. *Hecho: canal "logs" en cero.*
- [ ] **T3.10** Turnos posteriores. *Hecho: canal "turno posterior" en cero y sustitutos estables entre turnos.*

### F4 — Estados de falla

- [ ] **T4.1** Suite de bypass completa (lista en la spec 31). *Hecho: resultado caso por caso en el reporte.*
- [ ] **T4.2** Tareas de utilidad. *Hecho: pasan con protección y se mide la tasa de falsos positivos.*
- [ ] **T4.3** `detect/judge.py` con el judge local, opcional. *Hecho: la suite da el mismo resultado sin él; con él se reporta la diferencia.*
- [ ] **T4.4** Tests de modos de falla. *Hecho: cada fila de la tabla de la spec 31 tiene su test.*
- [ ] **T4.5** Medición de latencia p50 y p95 por etapa.
- [ ] **T4.6** `docs/known-leaks.md` con lo que todavía se filtra y por qué.
- [ ] **T4.7** *(Si hay tiempo)* mmBERT afinado, corrida con un modelo real, cuasi-identificadores.

### F5 — Reproducible

- [ ] **T5.1** Un comando que instala y corre la suite completa. *Hecho: verificado en un clon limpio.*
- [ ] **T5.2** CI que corre la suite en cada push.
- [ ] **T5.3** README en inglés: problema, cómo funciona, cómo correrlo, resultados y límites.
- [ ] **T5.4** Redacciones esperadas publicadas junto a los datos dummy.
- [ ] **T5.5** Barrido final de secretos y datos personales en el repo, y entrega.

## Qué se corta primero si falta tiempo

1. T4.7 completo.
2. T4.3: el sistema 2 queda diseñado y documentado como no implementado.
3. T3.8: la demo corre sin streaming y se declara como límite.
4. Adaptador de OpenAI Chat en T3.1: queda solo Anthropic Messages.

No se corta: la suite, la línea base, la matriz base en cero y el registro de límites.

## Riesgos

| ID | Riesgo | Mitigación |
|---|---|---|
| R-1 | El repo original de Tranquera no tiene licencia y el autor de este fork no figura en su equipo. Riesgo aceptado el 21/12: se entrega igual. | Crédito al equipo original en el README. El código nuevo vive en un paquete propio (`dlp/`, `harness/`) que se puede extraer a un repo limpio con un proxy mínimo propio. |
| R-2 | El etiquetador rinde mal en español. | El nivel de estructura y los validadores cubren el escenario de demo. Sustituir de más es reversible. |
| R-3 | El streaming con buffer rompe clientes reales. | La suite corre con el agente propio. El modo sin streaming es el camino seguro. |
| R-4 | El modelo local pesa demasiado para el jurado. | La suite no depende del sistema 2. |
| R-5 | El repo hereda datasets y material del hackathon que no corresponden a la entrega. | Barrido en T5.5 y decisión de qué carpetas se conservan. |

## Convenciones

Se mantienen las de [`README.md`](./README.md): una task por PR, branch `feature/<spec-id>-<slug>`, los cambios de spec van separados de los de código.
