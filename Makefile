# Aegis-MCP universal developer targets (see README "Quick Start") and
# performance targets (see README "Latency Budget & Load Testing").

ITERATIONS ?= 500
WARMUP ?= 50
MAX_P99_MS ?= 10.0
# Latency gate (mirrors CI): gate inspect p95, always report p99
GATE_PERCENTILE ?= 95
MAX_GATE_MS ?= 10.0
RATE ?= 500
DURATION ?= 60s
BASE_URL ?= http://127.0.0.1:8000

.PHONY: install dev test check docker bench bench-gate load redteam

## Install the locked dependency set (never pip/poetry)
install:
	uv sync --frozen

## Run the gateway locally with auto-reload on http://127.0.0.1:8000
dev:
	uv run uvicorn app.main:app --reload --port 8000

## TDD test cycle with coverage gate
test:
	uv run pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85

## Full quality gate: lock, format, lint, types, SAST, deps, complexity,
## coverage, fuzz self-test, detection KPIs, p95 latency regression and the
## promptfoo adversarial red-team (needs Node.js 22 / npx)
check:
	uv lock --check
	uv run black --check .
	uv run isort --check-only --profile black .
	uv run ruff check .
	uv run mypy --strict app tests fuzz scripts
	uv run bandit -c pyproject.toml -r app/
	uv run pip-audit
	uv run xenon --max-absolute B --max-modules A --max-average A app/
	uv run pytest -v --cov=app --cov-report=term-missing --cov-fail-under=90
	uv run python -m fuzz.fuzz_firewall --self-test
	uv run python -m scripts.evaluate_detection --min-recall 0.95 --max-fpr 0.02 --min-cases 300
	uv run python -m scripts.benchmark_latency --iterations 300 --gate-percentile ${GATE_PERCENTILE} --max-ms ${MAX_GATE_MS} --fail-on-regression
	uv run python -m scripts.run_promptfoo_redteam --fail-on-failure

## promptfoo adversarial red-team (L3): prompt injection, tool poisoning,
## cross-server shadowing, lethal trifecta, DLP bypass + benign controls
redteam:
	uv run python -m scripts.run_promptfoo_redteam --fail-on-failure

## Build the hardened production container image
docker:
	docker build -t aegis-mcp:latest .

## Reproducible latency benchmark (inspect + ASGI), JSON + Markdown summary
bench:
	uv run python -m scripts.benchmark_latency --iterations ${ITERATIONS} --warmup ${WARMUP} --max-p99-ms ${MAX_P99_MS}

## CI latency regression gate (exits 1 if MCPFirewall.inspect p95 > budget;
## p99 is still reported). Override with GATE_PERCENTILE=99 MAX_GATE_MS=5.0
bench-gate:
	uv run python -m scripts.benchmark_latency --iterations 300 --gate-percentile ${GATE_PERCENTILE} --max-ms ${MAX_GATE_MS} --fail-on-regression

## k6 load test against a running gateway (start mock upstream + uvicorn first)
load:
	k6 run -e BASE_URL=${BASE_URL} -e RATE=${RATE} -e DURATION=${DURATION} -e P99_MS=${MAX_P99_MS} benchmarks/load_k6.js
