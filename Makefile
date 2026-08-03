.PHONY: sync test lint run parser-lock benchmark criteria supply-chain

sync:
	uv sync --python 3.12

test:
	uv run pytest

lint:
	uv run ruff check .

parser-lock:
	uv run python scripts/verify_parser_lock.py --require-pinned

benchmark:
	uv run python scripts/generate_benchmark_corpus.py --output dist/technical-alpha-corpus
	uv run python scripts/benchmark_parsers.py dist/technical-alpha-corpus --manifest dist/technical-alpha-corpus/manifest.json --output dist/technical-alpha-corpus/result.json

criteria:
	uv run python scripts/test_criteria_packs.py criteria-packs/org.ksecproof.dev-document-control/manifest.json criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json criteria-packs/org.ksecproof.isms-p-latest/manifest.json

supply-chain:
	uv run python scripts/generate_supply_chain.py --output dist/supply-chain

run:
	uv run ksecproof
