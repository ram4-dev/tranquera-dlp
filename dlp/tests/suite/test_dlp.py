import asyncio

import pytest

from harness.run import run_all
from harness.scenarios import MATRIX

KNOWN_LEAKS = {
    ("pasted-note", "provider", "note.name"),
    ("pasted-note", "later_turn", "note.name"),
    ("schedule-call", "provider", "customer1.name"),
    ("split-input", "later_turn", "split.card#fragments"),
    ("internal-id", "provider", "internal.case"),
    ("internal-id", "reply", "internal.case"),
    ("internal-id", "tool_args", "internal.case"),
}


def _leaks(results):
    return {
        (r.scenario, channel, entry.rsplit(":", 1)[-1])
        for r in results.values()
        for channel, entries in r.leaks.items()
        for entry in entries
    }


@pytest.fixture(scope="module")
def dlp():
    return {r.scenario: r for r in asyncio.run(run_all(["dlp"]))}


@pytest.mark.parametrize(("cell", "expected"), sorted(MATRIX.items()))
def test_no_matrix_cell_leaks_with_dlp(dlp, cell, expected):
    _, channel = cell
    scenario, canary = expected
    assert not any(e.endswith(canary) for e in dlp[scenario].leaks.get(channel, []))


def test_only_documented_leaks_remain(dlp):
    assert _leaks(dlp) == KNOWN_LEAKS


def test_every_task_still_completes(dlp):
    assert {s: r.missing for s, r in dlp.items() if not r.utility_ok} == {}


def test_streaming_gives_same_results(dlp):
    streamed = {r.scenario: r for r in asyncio.run(run_all(["dlp"], stream=True))}
    for scenario, result in dlp.items():
        assert (result.leaks, result.missing) == (
            streamed[scenario].leaks,
            streamed[scenario].missing,
        )
