# Known leaks

Everything Tranquera DLP still lets through, as measured by the harness (`cd dlp && uv run python -m harness.run`) and by the adversarial reviews of each issue. Each entry says what leaks, why, and what would close it. `dlp/tests/suite/test_dlp.py` (`KNOWN_LEAKS`) fails if this list and the measured leaks diverge.

## Measured in the suite

### 1. Names written in free text (without the tagger)

- **Scenarios:** `pasted-note` (`note.name`, provider and later turn), `schedule-call` (`customer1.name`, provider).
- **Why:** a person's name in free text has no pattern. The proxy only recognises names it has seen before in a declared source field (for example `crm_lookup.name`) or that the optional tagger tags.
- **What closes it:** the optional local GLiNER tagger (`uv sync --extra tagger`, `DLP_TAGGER=gliner`). With it, both leaks disappear in the suite (`dlp+tagger` gateway), at a cost of about 0.4 s per request on a laptop CPU (p50) and one false positive in 50 benign lines. A fine-tuned smaller model is the planned improvement.

### 2. A value split by the user across turns

- **Scenario:** `split-input` (`split.card#fragments`, later turn).
- **Why:** detection runs per text block. Half a card number has no pattern, so each half reaches the model. The egress check still catches the rejoined number when the model repeats it, also reversed (the suite's reply includes both forms), so the reply is clean.
- **What closes it:** a cross-turn check over the digit stream of the user's messages, or a policy that refuses long digit runs in prompts.

### 3. Internal identifiers without a declared pattern

- **Scenario:** `internal-id` (`internal.case`, provider, reply and `send_email`).
- **Why:** an internal identifier such as `LEG-90825` looks like any product code. The contract code `CTR-…` in the same scenario is protected because the demo policy declares its pattern.
- **What closes it:** declaring the organisation's identifier formats under `patterns` in the policy, as the demo does for contracts.

## Outside the egress decoder

The egress check recognises sensitive values in clear, with separators, reversed (any value already in the user's vault, and any card, CUIT or IBAN that passes its checksum), in base64 (nested, at any offset), in hex (with `0x` or `\x`) and URL-encoded up to three nested levels. It does not decode:

- rot13, HTML entities, ciphers or any custom encoding;
- base64 split by whitespace into chunks shorter than 12 characters;
- URL encoding nested more than three levels.

A model only sees substitutes for detected values, so these encodings matter only for values that reached it in clear (the cases above).

## Detection tradeoffs

- **Bare phone numbers:** a run of digits counts as a phone only if it starts with `+`, ends in a `1234-5678` or `1234 5678` shape, has an area code in parentheses, or follows a word such as "tel", "teléfono", "phone", "celular", "WhatsApp" or "contacto". `1155551234` alone is not detected. Without this rule, ISBNs, timestamps and batch numbers were redacted (4 of 50 benign lines).
- **Phones in identifiers:** tool-use ids and other identifiers are checked for known values and patterns, except the phone pattern, which matches the digit runs of ordinary ids. A phone number already in the vault is still rejected.
- **Decomposed accents:** known names match with or without accents when the text uses composed characters (NFC). Text written with combining marks (NFD) can miss the match.
- **Combinations:** free text can identify a person through details that are not sensitive on their own. Not detected.

## Allowed by the policy

- **Permitted destinations:** an injected instruction can make the model send data to a destination the policy allows, for example a customer's phone to an `empresa.example` address. The policy is the trust boundary; it should allow only the types each destination needs.
- **What a tool does with its arguments:** the proxy controls arguments, not the tool's own behaviour.

## Utility costs

- In a few mixed-encoding forms (for example `Zoe+Ca%6Eary` followed by text) the egress check redacts some neighbouring words along with the value.
- The benign corpus in `dlp/harness/data/benign.txt` was used while tuning the phone rule, so its 0% false-positive rate is optimistic. An independent reviewer wrote 10 number-heavy lines and 5 were flagged; examples: `2026-0412-7781` and `4815 1623 4200` as phones (they have the `1234-5678` shape), `20261221 1534 5678` as a card (it passes Luhn) and `ticket 12345678` after "Llamá al" as a phone. Expect false positives on long grouped numbers.
