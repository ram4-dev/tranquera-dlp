import pytest

from tranquera_dlp.walker import Origin, UnsupportedContent, apply, iter_slots


def body(messages, **extra):
    return {"model": "m", "max_tokens": 10, "messages": messages, **extra}


def test_slots_cover_every_text_field():
    request = body(
        [
            {"role": "user", "content": "plain"},
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "hmm", "signature": "s"},
                    {"type": "text", "text": "calling"},
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "crm_lookup",
                        "input": {"q": "x", "n": 123456789, "nested": [{"deep": "y"}]},
                    },
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "{}"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [{"type": "text", "text": "z"}],
                    },
                    {"type": "document", "title": "t", "source": {"type": "text", "data": "d"}},
                ],
            },
        ],
        system=[{"type": "text", "text": "sys"}],
        tools=[
            {
                "name": "crm_lookup",
                "description": "desc",
                "input_schema": {"type": "object", "properties": {"q": {"description": "qq"}}},
            }
        ],
    )
    slots = iter_slots(request)
    origins = {s.origin for s in slots}
    assert origins == set(Origin) - {Origin.CITATION, Origin.REQUEST_CONTROL}
    by_path = {s.path: s for s in slots}
    assert by_path[("messages", 1, "content", 2, "input", "nested", 0, "deep")].text == "y"
    assert by_path[("messages", 1, "content", 2, "input", "n")].text == "123456789"
    assert by_path[("messages", 2, "content", 0, "content")].tool_name == "crm_lookup"
    assert by_path[("messages", 2, "content", 1, "content", 0, "text")].tool_name == "crm_lookup"


@pytest.mark.parametrize(
    "block",
    [
        {"type": "image", "source": {"type": "base64", "data": "..."}},
        {
            "type": "document",
            "source": {"type": "base64", "media_type": "application/pdf", "data": "x"},
        },
        {"type": "redacted_thinking", "data": "x"},
        {"type": "server_tool_use", "id": "s", "name": "web_search", "input": {}},
        {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "image", "source": {}}]},
        {"type": "brand_new_block"},
    ],
)
def test_unsupported_blocks_rejected(block):
    with pytest.raises(UnsupportedContent):
        iter_slots(body([{"role": "user", "content": [block]}]))


@pytest.mark.parametrize(
    "message",
    [
        {"role": "user", "content": [{"type": "text", "text": "a", "extra": "x"}]},
        {"role": "user", "content": [{"type": "text", "text": ["not", "a", "string"]}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "x": "y"}]},
        {
            "role": "user",
            "content": [{"type": "document", "source": {"type": "text", "data": "d", "x": "y"}}],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "document",
                    "source": {"type": "text", "media_type": "application/pdf", "data": "d"},
                }
            ],
        },
        {
            "role": "assistant",
            "content": [{"type": "thinking", "thinking": "t", "signature": "has spaces!"}],
        },
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t", "name": "a b", "input": {}}],
        },
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t", "name": "a", "input": "not an object"}],
        },
        {"role": "system", "content": "x"},
        {"role": "user", "content": "x", "name": "y"},
    ],
)
def test_malformed_or_unknown_fields_rejected(message):
    with pytest.raises(UnsupportedContent):
        iter_slots(body([message]))


@pytest.mark.parametrize(
    "extra",
    [
        {"metadata": {"user_id": "u", "other": "x"}},
        {"tool_choice": {"type": "tool", "name": "a@b.com"}},
        {"thinking": {"type": "enabled", "budget_tokens": 10, "note": "x"}},
        {"stop_sequences": "x"},
        {"model": "has spaces"},
        {
            "system": [
                {"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "note": "x"}}
            ]
        },
        {"tools": [{"name": "t", "input_schema": {}, "extra": "x"}]},
    ],
)
def test_malformed_controls_rejected(extra):
    with pytest.raises(UnsupportedContent):
        iter_slots(body([], **extra))


def test_dict_keys_are_slots_and_can_be_renamed():
    request = body(
        [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t",
                        "name": "a",
                        "input": {"k@x.com": {"inner": "v"}},
                    }
                ],
            }
        ]
    )
    slots = iter_slots(request)
    key_slot = next(s for s in slots if s.text == "k@x.com")
    value_slot = next(s for s in slots if s.text == "v")
    out = apply(request, {key_slot.path: "[[EMAIL_abcd]]", value_slot.path: "w"})
    assert out["messages"][0]["content"][0]["input"] == {"[[EMAIL_abcd]]": {"inner": "w"}}


def test_unknown_top_level_field_rejected():
    with pytest.raises(UnsupportedContent):
        iter_slots(body([], mcp_servers=[{"url": "https://x"}]))


def test_server_tool_definition_rejected():
    with pytest.raises(UnsupportedContent):
        iter_slots(body([], tools=[{"type": "web_search_20250305", "name": "web_search"}]))


def test_apply_returns_modified_copy():
    request = body([{"role": "user", "content": [{"type": "text", "text": "a"}]}])
    out = apply(request, {("messages", 0, "content", 0, "text"): "b"})
    assert out["messages"][0]["content"][0]["text"] == "b"
    assert request["messages"][0]["content"][0]["text"] == "a"


def _assistant_with_caller(caller):
    return body(
        [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "crm_lookup",
                        "input": {"q": "x"},
                        "caller": caller,
                    }
                ],
            },
        ]
    )


@pytest.mark.parametrize(
    "caller",
    [
        {"type": "direct"},
        {"type": "code_execution_20250825", "tool_id": "srvtoolu_01abc"},
    ],
)
def test_tool_use_caller_is_accepted(caller):
    assert iter_slots(_assistant_with_caller(caller))


@pytest.mark.parametrize("caller", ["direct", None, ["direct"]])
def test_tool_use_caller_must_be_an_object(caller):
    with pytest.raises(UnsupportedContent):
        iter_slots(_assistant_with_caller(caller))


def test_tool_use_caller_rejects_unknown_fields():
    with pytest.raises(UnsupportedContent):
        iter_slots(_assistant_with_caller({"type": "direct", "note": "x"}))


def test_tool_use_caller_values_are_identifiers_and_carry_no_sensitive_data():
    slots = [
        s
        for s in iter_slots(_assistant_with_caller({"type": "direct"}))
        if s.origin is Origin.IDENTIFIER
    ]
    assert any("caller" in [getattr(p, "name", p) for p in s.path] for s in slots)
    with pytest.raises(UnsupportedContent):
        iter_slots(_assistant_with_caller({"type": "direct", "tool_id": "ana.gomez@example.com"}))


def test_unknown_tool_use_field_still_rejected():
    request = body(
        [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "crm_lookup",
                        "input": {},
                        "extra": "x",
                    }
                ],
            }
        ]
    )
    with pytest.raises(UnsupportedContent):
        iter_slots(request)
