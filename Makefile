# Tranquera DLP entry points. Requires uv (https://docs.astral.sh/uv/).

.PHONY: eval eval-tagger demo demo-real expected

# Full suite on a clean clone, no API keys: lint, tests and the leak report.
eval:
	cd dlp && uv sync --frozen && uv run ruff check . && uv run pytest -q \
	  && uv run python -m harness.run --gateway passthrough legacy dlp --out reports/latest
	@echo "Report: dlp/reports/latest/results.md"

# Same report plus the optional local GLiNER tagger (downloads ~1 GB once).
eval-tagger:
	cd dlp && uv sync --frozen --extra tagger \
	  && uv run --extra tagger python -m harness.run --out reports/latest-tagger
	@echo "Report: dlp/reports/latest-tagger/results.md"

# Live demo: mock model, DLP proxy and agent over real sockets. SCENARIO=<id> to pick another.
SCENARIO ?= inbox-injection
demo:
	cd dlp && uv sync --frozen && uv run python -m harness.demo --scenario $(SCENARIO)

# Same demo against a real Messages API provider (needs ANTHROPIC_API_KEY and MODEL=<id>;
# DLP_UPSTREAM_URL selects another Anthropic-compatible endpoint).
demo-real:
	@test -n "$(MODEL)" || { echo "MODEL is required: make demo-real MODEL=<model id>"; exit 2; }
	cd dlp && uv sync --frozen && uv run python -m harness.demo --real --scenario $(SCENARIO) \
	  --model $(MODEL)

# Regenerate the published expected redactions after changing data or scenarios.
expected:
	cd dlp && uv run python -m harness.expected
