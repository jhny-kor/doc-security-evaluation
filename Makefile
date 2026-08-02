.PHONY: sync test lint run parser-lock supply-chain

sync:
	uv sync --python 3.12

test:
	uv run pytest

lint:
	uv run ruff check .

parser-lock:
	uv run python scripts/verify_parser_lock.py --require-pinned

supply-chain:
	uv run python scripts/generate_supply_chain.py --output dist/supply-chain

run:
	uv run ksecproof
