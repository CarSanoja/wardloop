.PHONY: install lint format typecheck security test check demo benchmark arena clean

install:
	uv sync --extra dev

lint:
	uv run ruff check src tests

format:
	uv run ruff format --check src tests

typecheck:
	uv run mypy src

security:
	uv run bandit -q -r src

test:
	uv run pytest --cov=wardloop --cov-report=term-missing

check: lint format typecheck security test

demo:
	uv run wardloop demo

benchmark:
	uv run wardloop benchmark

arena:
	uv run wardloop arena --host 127.0.0.1 --port 8787

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache build dist .coverage htmlcov .wardloop
