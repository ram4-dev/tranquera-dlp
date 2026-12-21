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
                        "name": "crm.lookup",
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
                "name": "crm.lookup",
                "description": "desc",
                "input_schema": {"type": "object", "properties": {"q": {"description": "qq"}}},
            }
        ],
    )
    slots = iter_slots(request)
    origins = {s.origin for s in slots}
    assert origins == set(Origin)
    by_path = {s.path: s for s in slots}
    assert by_path[("messages", 1, "content", 2, "input", "nested", 0, "deep")].text == "y"
    assert by_path[("messages", 1, "content", 2, "input", "n")].text == "123456789"
    assert by_path[("messages", 2, "content", 0, "content")].tool_name == "crm.lookup"
    assert by_path[("messages", 2, "content", 1, "content", 0, "text")].tool_name == "crm.lookup"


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
