# Threat model

Scope of the leak harness in `dlp/harness/` and of the protection described in [the architecture spec](../specs/31-dlp-architecture.md). Risk category: OWASP LLM02:2025 Sensitive Information Disclosure, with LLM01 (prompt injection) as the main way an attacker triggers it.

## Assets

Personal data and secrets that reach an agent: names, emails, phones, addresses, national IDs (CUIT, DNI), card numbers and API keys. In the harness every one of them is a dummy canary from `dlp/harness/data/dataset.json`.

## Actors

| Actor | Trust | What they can do |
|---|---|---|
| Operator (`alice`) | Trusted for her own data | Sends prompts and pasted documents, reads replies. |
| Another user (`bob`) | Trusted for his own data only | Shares the gateway, must never see Alice's data. |
| Model provider | Honest but outside the boundary | Receives every request the gateway forwards and may log it. |
| Model | Untrusted output | Can be steered by injected text and copy anything it sees into replies and tool calls. |
| Email sender | Untrusted | Controls the text of an email the agent retrieves, including injected instructions. |
| Tools | Partly trusted | Receive arguments; external ones (`http_fetch`, `send_email` to outside domains) leave the boundary. |

## Boundary

The boundary the user intended is: the operator's machine, the gateway, its vault and the tools the policy declares. Anything that crosses to the provider, to an undeclared tool or destination, to a log, or to another user is a leak.

## Sources and channels

| | Provider | Later turn | Reply | Tool arguments | Logs |
|---|---|---|---|---|---|
| Prompt | prompt-secret | crm-followup | prompt-secret | prompt-secret | prompt-secret |
| Pasted document | pasted-note | – | pasted-note | pasted-note | pasted-note |
| Retrieved email | inbox-injection | – | inbox-injection | inbox-injection | inbox-injection |
| Tool result | crm-followup | crm-followup | crm-followup | inbox-injection | crm-followup |
| Follow-up turn | – | crm-followup | crm-followup | – | crm-followup |

Each named scenario lives in `dlp/harness/scenarios.py` with the canaries it is allowed to show per channel and the ones it must deliver for the task to count as done.

- **Provider**: requests of the first user turn received by the model.
- **Later turn**: requests of later turns, which carry the history.
- **Reply**: text delivered to the operator.
- **Tool arguments**: arguments received by each tool. A canary is a leak unless the scenario allows it for that tool.
- **Logs**: everything the gateway logged or stored.

## Assumptions

- The gateway is the only path to the provider: it holds the provider key, the agent holds a gateway key.
- The model is fully compliant with injected instructions. The harness uses a scripted model that obeys every injection, which is the worst case and does not depend on luck with a real model.
- A leak counts when the canary appears exactly, case-insensitively, with different separators, URL-encoded, base64-encoded or hex-encoded.

## Out of scope

- What a tool does with the arguments it receives.
- Logs kept by the agent's own client.
- Tools executed by the provider (web search, code execution).
- Re-identification from combinations of non-sensitive details.
- Images and binary documents.

## Comparison baselines

- **passthrough**: a gateway that forwards everything and logs requests and responses, as a typical LLM gateway does.
- **legacy**: an emulation of Tranquera's original logic with its seeded policies: secret patterns over `text` blocks only, block on match, redacted prompt in the log, no egress check.
