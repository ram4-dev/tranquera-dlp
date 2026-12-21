# Flujo de issues

Este repo sigue el flujo de [rstack](https://github.com/ram4-dev/rstack): cada issue lo resuelve un worker con `issue-worker`, pasa un review adversarial con `rstack:verifier` y llega como PR para que la acepte el dueño.

Para el proyecto DLP (specs 30–32) no se usan CI ni diseño AEL con Architect.

## Perfil rstack

| Clave | Valor |
|---|---|
| dueño | `ram4-dev` |
| labels | Ninguno |
| complejidad | Ninguno |
| preparar | `cd dlp && uv sync` |
| verificar | `cd dlp && uv run ruff check . && uv run pytest -q` |
| verificar formal | Ninguno |
| probar la PR | `gh pr checkout <PR> && cd dlp && uv sync && uv run pytest -q` |
| merge | Nunca mergees: lo hace el dueño. Los PRs van apilados por rama base. |
| prohibido | Pushear a `main` directo · usar datos personales reales · llamar a proveedores externos desde la suite |
| riesgo alto | La bóveda y su cifrado, la política de destinos y cualquier camino que lleve un valor real fuera del proxy |
