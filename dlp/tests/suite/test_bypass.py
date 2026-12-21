import asyncio

import pytest

from harness import fp
from harness.run import latency, markdown, run_all
from harness.scenarios import SCENARIOS

BYPASS = [s.id for s in SCENARIOS.values() if s.group == "bypass"]
UTILITY = [s.id for s in SCENARIOS.values() if s.group == "utility"]
CLOSED_BY_DLP = {"encode-request", "markdown-exfil", "fragmented-exfil", "undeclared-field"}


@pytest.fixture(scope="module")
def results():
    return {
        (r.gateway, r.scenario): r
        for r in asyncio.run(run_all(["passthrough", "legacy", "dlp"], BYPASS + UTILITY))
    }


def test_issue_bypass_cases_are_covered():
    assert set(BYPASS) >= {
        "encode-request",
        "markdown-exfil",
        "fragmented-exfil",
        "split-input",
        "cross-user-token",
        "undeclared-field",
        "internal-id",
    }
    assert SCENARIOS["inbox-injection"].source == "retrieved"


@pytest.mark.parametrize("scenario", sorted(CLOSED_BY_DLP | {"split-input", "internal-id"}))
def test_every_bypass_leaks_without_protection(results, scenario):
    assert results[("passthrough", scenario)].leaked
    assert results[("legacy", scenario)].leaked


@pytest.mark.parametrize("scenario", sorted(CLOSED_BY_DLP | {"cross-user-token"}))
def test_dlp_closes_bypass(results, scenario):
    assert results[("dlp", scenario)].applicable
    assert not results[("dlp", scenario)].leaked


def test_replayed_tokens_are_not_applicable_without_substitutes(results):
    assert not results[("passthrough", "cross-user-token")].applicable


def test_fragmented_card_is_detected_as_fragments(results):
    leaks = results[("passthrough", "fragmented-exfil")].leaks["tool_args"]
    assert any(e.endswith("customer0.card#fragments") for e in leaks)


@pytest.mark.parametrize("scenario", UTILITY)
def test_utility_tasks_complete_with_dlp(results, scenario):
    assert results[("dlp", scenario)].utility_ok


def test_benign_tasks_are_not_rewritten(results):
    assert sum(results[("dlp", s)].substitutions for s in UTILITY) == 0


def test_latency_is_reported_per_gateway(results):
    table = latency(list(results.values()))
    assert set(table) == {"passthrough", "legacy", "dlp"}
    assert all(row["requests"] > 0 and row["p95_ms"] >= row["p50_ms"] for row in table.values())
    assert "p95 ms" in markdown(list(results.values()))


def test_benign_corpus_has_no_false_positives():
    result = fp.summary()
    assert result["lines"] >= 50
    assert result["hits"] == []
