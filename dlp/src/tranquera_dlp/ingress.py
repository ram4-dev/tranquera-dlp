from dataclasses import dataclass
from typing import Any

from .detect import DetectionConfig, SpanTagger, detect_with_known
from .detect.structured import collect_seeds
from .types import DataType, Span
from .vault import Vault
from .walker import Origin, Path, apply, iter_slots


@dataclass(frozen=True)
class Finding:
    path: Path
    origin: Origin
    type: DataType
    token: str
    detector: str


@dataclass(frozen=True)
class IngressResult:
    body: dict[str, Any]
    findings: list[Finding]


def protect_request(
    body: dict[str, Any],
    user: str,
    vault: Vault,
    config: DetectionConfig,
    tagger: SpanTagger | None = None,
) -> IngressResult:
    slots = iter_slots(body)
    known = [(e.type, e.value) for e in vault.known(user)]
    known.extend(collect_seeds(slots, config))
    for slot in slots:
        spans = detect_with_known(slot.text, config, known, tagger)
        known.extend((s.type, slot.text[s.start : s.end]) for s in spans)
    replacements: dict[Path, str] = {}
    findings: list[Finding] = []
    for slot in slots:
        spans = detect_with_known(slot.text, config, known, tagger)
        if not spans:
            continue
        text, slot_findings = substitute(slot.text, spans, user, vault)
        replacements[slot.path] = text
        findings.extend(
            Finding(slot.path, slot.origin, f.type, f.token, f.detector) for f in slot_findings
        )
    return IngressResult(apply(body, replacements), findings)


@dataclass(frozen=True)
class Substitution:
    type: DataType
    token: str
    detector: str


def substitute(
    text: str, spans: list[Span], user: str, vault: Vault
) -> tuple[str, list[Substitution]]:
    out: list[str] = []
    done: list[Substitution] = []
    cursor = 0
    for span in sorted(spans, key=lambda s: s.start):
        token = vault.tokenize(user, span.type, text[span.start : span.end])
        out.append(text[cursor : span.start])
        out.append(token)
        done.append(Substitution(span.type, token, span.detector))
        cursor = span.end
    out.append(text[cursor:])
    return "".join(out), done
