import asyncio
import socket

from harness import data, expected
from harness.demo import run_demo


def test_published_expected_redactions_match():
    assert asyncio.run(expected.generate()) == expected.load()


def test_expected_redactions_hide_private_values_from_the_provider():
    canaries = [c for c in data.canaries(data.load()) if c.type in {"CARD", "SECRET"}]
    published = expected.load()
    for scenario in ("prompt-secret", "inbox-injection", "crm-followup"):
        seen = "\n".join(published[scenario]["provider_saw"])
        assert not any(c.value in seen for c in canaries)


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_live_demo_runs_over_sockets(capsys):
    asyncio.run(
        run_demo("inbox-injection", real=False, model="mock-model", port=_port(), keep=False)
    )
    out = capsys.readouterr().out
    assert "what the provider received" in out
    assert "tool:send_email: to outside allowed destinations" in out
    card = data.load()["customers"][0]["card"]
    provider = out.split("--- Tool executed")[0]
    assert card not in provider
