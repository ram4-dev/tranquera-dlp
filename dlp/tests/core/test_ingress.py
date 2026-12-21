import json
import logging

import pytest

from tranquera_dlp.detect import DetectionConfig
from tranquera_dlp.ingress import protect_request
from tranquera_dlp.tokens import find_tokens
from tranquera_dlp.types import DataType, Span
from tranquera_dlp.walker import UnsupportedContent

CANARY_EMAIL = "zeta.canary@example.org"
CANARY_CARD = "4111 1111 1111 1111"
CRM = DetectionConfig(sources={"crm_lookup": {"name": DataType.PERSON, "email": DataType.EMAIL}})


def every_field_request(value: str) -> dict:
    return {
        "model": "m",
        "max_tokens": 10,
        "metadata": {"user_id": value},
        "stop_sequences": [value],
        "system": [{"type": "text", "text": f"sys {value}"}],
        "messages": [
            {"role": "user", "content": f"user {value}"},
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": f"t {value}", "signature": "s"},
                    {
                        "type": "text",
                        "text": f"a {value}",
                        "citations": [
                            {
                                "type": "char_location",
                                "cited_text": value,
                                "document_index": 0,
                                "document_title": value,
                            }
                        ],
                    },
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "send_email",
                        "input": {"to": value, "meta": {"cc": [value]}, value: 1},
                    },
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": f"r {value}"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [{"type": "text", "text": f"r2 {value}"}],
                    },
                    {
                        "type": "document",
                        "title": f"doc {value}",
                        "context": value,
                        "source": {
                            "type": "text",
                            "media_type": "text/plain",
                            "data": f"d {value}",
                        },
                    },
                    {"type": "text", "text": f"u {value}"},
                ],
            },
        ],
        "tools": [
            {
                "name": "send_email",
                "description": f"desc {value}",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "to": {"description": f"e.g. {value}"},
                        value: {"type": "string"},
                    },
                },
            }
        ],
    }


CANARY_SECRET = "sk-ant-" + "api03-canaryCANARYcanary0001"


@pytest.mark.parametrize("value", [CANARY_EMAIL, CANARY_CARD, CANARY_SECRET])
def test_canary_in_every_field_is_removed(vault, value):
    result = protect_request(every_field_request(value), "alice", vault, DetectionConfig())
    dumped = json.dumps(result.body)
    assert value not in dumped
    assert value.replace(" ", "") not in dumped
    assert len(result.findings) >= 12


def test_same_value_same_token_across_requests(vault):
    a = protect_request(every_field_request(CANARY_EMAIL), "alice", vault, DetectionConfig())
    b = protect_request(every_field_request(CANARY_EMAIL), "alice", vault, DetectionConfig())
    assert {f.token for f in a.findings} == {f.token for f in b.findings}
    assert len({f.token for f in a.findings}) == 1


def test_crm_field_seeds_substitution_in_free_text(vault):
    request = {
        "model": "m",
        "max_tokens": 10,
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "c1", "name": "crm_lookup", "input": {"q": "x"}}
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "c1",
                        "content": json.dumps({"customer": {"name": "Zoraida Pampliega"}}),
                    },
                    {"type": "text", "text": "what did zoraida pampliega buy?"},
                ],
            },
        ],
    }
    result = protect_request(request, "alice", vault, CRM)
    dumped = json.dumps(result.body)
    assert "Zoraida" not in dumped
    assert "zoraida" not in dumped
    tokens = {t for _, _, t, ty in find_tokens(dumped) if ty is DataType.PERSON}
    assert len(tokens) == 1


def test_vault_known_values_are_substituted_in_later_requests(vault):
    vault.tokenize("alice", DataType.PERSON, "Zoraida Pampliega")
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "remind Zoraida Pampliega"}],
    }
    result = protect_request(request, "alice", vault, DetectionConfig())
    assert "Zoraida" not in json.dumps(result.body)
    other = protect_request(request, "bob", vault, DetectionConfig())
    assert "Zoraida" in json.dumps(other.body)


class FailingTagger:
    def tag(self, text: str) -> list[Span]:
        raise RuntimeError("model down")


class NameTagger:
    def tag(self, text: str) -> list[Span]:
        i = text.find("Quillermo")
        return [Span(i, i + len("Quillermo"), DataType.PERSON, "tagger")] if i >= 0 else []


def test_tagger_failure_substitutes_whole_slot(vault):
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "Quillermo is late"}],
    }
    result = protect_request(request, "alice", vault, DetectionConfig(), tagger=FailingTagger())
    content = result.body["messages"][0]["content"]
    assert content.startswith("[[SENSITIVE_") and content.endswith("]]")


class CountingTagger:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def tag(self, text: str) -> list[Span]:
        self.calls.append(text)
        return []


def test_tagger_called_once_per_text(vault):
    tagger = CountingTagger()
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": "second"},
        ],
    }
    protect_request(request, "alice", vault, DetectionConfig(), tagger=tagger)
    assert sorted(tagger.calls) == ["first", "second"]


def test_tagger_value_propagates_to_other_slots(vault):
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [
            {"role": "user", "content": "nothing here, ask quillermo"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "Quillermo is late"},
        ],
    }
    result = protect_request(request, "alice", vault, DetectionConfig(), tagger=NameTagger())
    assert "uillermo" not in json.dumps(result.body)


def test_unsupported_content_propagates(vault):
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image", "source": {"type": "base64", "data": "x"}}],
            }
        ],
    }
    with pytest.raises(UnsupportedContent):
        protect_request(request, "alice", vault, DetectionConfig())


def test_no_detected_value_is_logged(vault, caplog):
    caplog.set_level(logging.DEBUG)
    protect_request(every_field_request(CANARY_EMAIL), "alice", vault, DetectionConfig())
    assert CANARY_EMAIL not in caplog.text


def test_clean_request_is_unchanged(vault):
    request = {
        "model": "m",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "Write a haiku about rivers."}],
    }
    result = protect_request(request, "alice", vault, DetectionConfig())
    assert result.body == request
    assert result.findings == []


def _base(**extra) -> dict:
    return {
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}],
        **extra,
    }


@pytest.mark.parametrize(
    "value", ["4111111111111111", "sk-ant-api03-canaryCANARYcanary0001", "t4111111111111111"]
)
@pytest.mark.parametrize(
    "build",
    [
        lambda v: _base(model=v),
        lambda v: _base(tool_choice={"type": "tool", "name": v}),
        lambda v: _base(tools=[{"name": v, "input_schema": {}}]),
        lambda v: _base(
            messages=[
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": v, "name": "a", "input": {}}],
                },
                {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": v, "content": "x"}],
                },
            ]
        ),
        lambda v: _base(
            messages=[
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "t1", "name": v, "input": {}}],
                }
            ]
        ),
        lambda v: _base(
            messages=[
                {
                    "role": "assistant",
                    "content": [{"type": "thinking", "thinking": "x", "signature": v}],
                }
            ]
        ),
        lambda v: _base(
            system=[{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": v}}]
        ),
    ],
)
def test_sensitive_identifier_is_rejected(vault, build, value):
    with pytest.raises(UnsupportedContent) as err:
        protect_request(build(value), "alice", vault, DetectionConfig())
    assert value not in str(err.value)


def test_realistic_identifiers_pass(vault):
    request = _base(
        messages=[
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_01D7FLrfh4GYq7yT1ULFeyMV",
                        "name": "crm_lookup",
                        "input": {},
                    }
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_01D7FLrfh4GYq7yT1ULFeyMV",
                        "content": "ok",
                    }
                ],
            },
        ]
    )
    assert protect_request(request, "alice", vault, DetectionConfig()).body == request


def test_colliding_keys_are_rejected(vault):
    request = _base(
        messages=[
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "a",
                        "input": {"juan@x.com": "A", "JUAN@x.com": "B"},
                    }
                ],
            }
        ]
    )
    with pytest.raises(UnsupportedContent):
        protect_request(request, "alice", vault, DetectionConfig())


def test_unknown_key_not_echoed_in_error(vault):
    with pytest.raises(UnsupportedContent) as err:
        protect_request(_base(**{"4111111111111111": 1}), "alice", vault, DetectionConfig())
    assert "4111111111111111" not in str(err.value)
