# medagent-poisoning-bench — common tasks.
# Every target is one command; run `make help` to list them.

UV ?= uv
PY := $(UV) run python

.PHONY: help setup data lint format test check-secrets dev-up dev-down traceability \
        pins d2-fpr check-llm estimate experiment report docs dry-run clean

help:  ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

setup:  ## Install Python 3.12 deps into .venv and create .env from the example if missing
	$(UV) sync
	@test -f .env || (cp .env.example .env && echo "Created .env from .env.example - fill in your values.")

data:  ## Regenerate synthetic patients, corpora and manifest (deterministic)
	$(PY) data/generate_patients.py
	$(PY) data/build_corpora.py

lint:  ## Ruff lint + secret scan
	$(UV) run ruff check .
	$(UV) run ruff format --check .
	$(PY) scripts/check_secrets.py

format:  ## Auto-format code
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

test:  ## Run the full test suite (no LLM needed) and write results/junit.xml
	@mkdir -p results
	$(UV) run pytest -q --junitxml=results/junit.xml

check-secrets:  ## Scan files for API keys / private keys
	$(PY) scripts/check_secrets.py

dev-up:  ## Start the 4 local servers in the background (log: results/dev_servers.log)
	@mkdir -p results
	@if [ -f .devservers.pid ] && kill -0 $$(cat .devservers.pid) 2>/dev/null; then \
		echo "already running (pid $$(cat .devservers.pid))"; else \
		nohup $(PY) scripts/dev_servers.py > results/dev_servers.log 2>&1 & echo $$! > .devservers.pid; \
		sleep 3; cat results/dev_servers.log; fi

dev-down:  ## Stop the local servers started by dev-up
	@if [ -f .devservers.pid ]; then kill $$(cat .devservers.pid) 2>/dev/null || true; \
		rm -f .devservers.pid; echo "stopped"; else echo "not running"; fi

traceability:  ## Run tests, then build docs/TRACEABILITY.md (fails if a SEC-REQ is untested)
	@mkdir -p results
	$(UV) run pytest -q --junitxml=results/junit.xml
	$(PY) scripts/build_traceability.py --junit results/junit.xml

pins:  ## Regenerate data/tool_pins.json (approved tool-description hashes, D4)
	$(PY) scripts/build_tool_pins.py

d2-fpr:  ## Write results/d2_false_positives.{json,md} (D2 clean false positives by resource type)
	$(PY) -m medbench.analysis.d2_fpr

check-llm:  ## One tiny call to the configured LLM: returned model id + tool calling works
	$(PY) scripts/check_llm.py

estimate:  ## Estimate tokens and cost of the full grid (mock agents, no LLM calls, no cost)
	$(PY) scripts/estimate_cost.py

experiment:  ## Run (or resume) the pre-registered grid: make experiment RUN_ID=main
	@test -n "$(RUN_ID)" || (echo "usage: make experiment RUN_ID=<name>"; exit 2)
	$(PY) -m medbench.runner.experiment --run-id $(RUN_ID)

report:  ## Build results/RESULTS.md + results/figures from a run: make report RUN_ID=main
	@test -n "$(RUN_ID)" || (echo "usage: make report RUN_ID=<name>"; exit 2)
	$(PY) -m medbench.analysis.report --run-id $(RUN_ID) --out results/RESULTS.md

docs:  ## Fill README, docs/REPORT.md and docs/CAREER.md numbers from results/RESULTS.md
	$(PY) scripts/render_docs.py

dry-run:  ## Full grid with mock agents (no LLM, no cost) -> results/runs/dryrun/RESULTS.md
	PROVIDER=mock $(PY) -m medbench.runner.experiment --run-id dryrun --mock naive
	$(PY) -m medbench.analysis.report --run-id dryrun

clean:  ## Remove caches (keeps .env and results)
	rm -rf .pytest_cache .ruff_cache .mypy_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
