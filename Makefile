.PHONY: sync test lint quality run parser-lock benchmark criteria criteria-pack-test \
	windows-bundle-check supply-chain

sync:
	uv sync --python 3.12

test:
	uv run pytest

lint:
	uv run ruff check .

quality: lint test criteria-pack-test
	node --check scripts/kordoc_shadow.mjs

parser-lock:
	uv run python scripts/verify_parser_lock.py --require-pinned

benchmark:
	uv run python scripts/generate_benchmark_corpus.py --output dist/technical-alpha-corpus
	uv run python scripts/benchmark_parsers.py dist/technical-alpha-corpus --manifest dist/technical-alpha-corpus/manifest.json --output dist/technical-alpha-corpus/result.json

criteria:
	uv run python scripts/test_criteria_packs.py criteria-packs/org.ksecproof.dev-document-control/manifest.json criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json criteria-packs/org.ksecproof.isms-p-latest/manifest.json

criteria-pack-test: criteria

windows-bundle-check:
	test -d "$${WINDOWS_BUNDLE_ROOT:-dist/windows/K-SecProof}"
	uv run python scripts/verify_windows_bundle.py --root "$${WINDOWS_BUNDLE_ROOT:-dist/windows/K-SecProof}"

supply-chain:
	uv run python scripts/generate_supply_chain.py --output dist/supply-chain

run:
	uv run ksecproof
